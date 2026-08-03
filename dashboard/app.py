"""
AgentGate — Backend API Server (Aiven MySQL)
"""

import os
import sys
import logging
import traceback
import pymysql
from threading import Lock
from datetime import datetime
from flask import Flask, send_from_directory, request, jsonify, session, redirect
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

app = Flask(__name__)

SECRET_KEY = os.environ.get('SECRET_KEY')
if not SECRET_KEY:
    raise ValueError("SECRET_KEY environment variable is required but not set")
app.config['SECRET_KEY'] = SECRET_KEY
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('ENV') == 'production'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_PERMANENT'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour

CORS(app, origins=['https://agentgate-ma1m.onrender.com'], supports_credentials=True)

# ── Rate Limiter (NO GLOBAL LIMITS) ──────────────────────────────────
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[]  # No global limit
)

# ── Logger ──────────────────────────────────────────────────────────────
logger = logging.getLogger(__name__)

# ── Thread Lock for Shared State ────────────────────────────────────────
incident_lock = Lock()

# ── Auth ──────────────────────────────────────────────────────────────────
from dashboard.auth import (
    authenticate_user, login_required, permission_required, role_required,
    api_key_required, create_user, delete_user, update_user_role, list_users,
    get_user_role, get_user_by_username, users_exist, validate_password,
    PERMISSIONS,
    mfa_verified_required
)

# ── Imports ────────────────────────────────────────────────────────────────
from src.event_severity import parse_auth_log, parse_nginx_log, parse_network_traffic, parse_port_scan_log, classify_event
from src.correlation_engine import CorrelationEngine
from src.threat_intel import ThreatIntel
from src.risk_bands import get_band
from src.enforcement_engine import EnforcementEngine
from src.llm_reasoner import LLMReasoner
from src.honeypot_router import HoneypotRouter
from src.mobile_alerts import MobileAlertService
from src.feedback_loop import FeedbackLoop, Incident

# ── Initialize ────────────────────────────────────────────────────────────
correlation_engine = CorrelationEngine()
threat_intel = ThreatIntel()
enforcement_engine = EnforcementEngine(environment="cloud")
honeypot_router = HoneypotRouter()
feedback_loop = FeedbackLoop()

incident_history = []
counter = 0


# ── Serve Frontend ────────────────────────────────────────────────────────

@app.route('/')
def root():
    return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'pages'), 'dashboard.html')

@app.route('/pages/<path:path>')
def serve_pages(path):
    if path in ['login.html', 'how-to.html']:
        return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'pages'), path)

    if not session.get('logged_in'):
        return redirect('/pages/login.html')

    if not session.get('mfa_verified', False):
        return redirect('/pages/login.html?mfa_required=true')

    return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'pages'), path)

@app.route('/css/<path:path>')
def serve_css(path):
    return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'css'), path)

@app.route('/js/<path:path>')
def serve_js(path):
    return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'js'), path)

@app.route('/favicon.ico')
def favicon():
    return '', 204


# ── Auth Routes ────────────────────────────────────────────────────────────

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Invalid request'}), 400

        username = data.get('username')
        password = data.get('password')
        totp_code = data.get('totp_code')
        backup_code = data.get('backup_code')

        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400

        # ── STEP 1: Check lockout status ──
        from dashboard.auth import check_lockout_status, record_failed_attempt, clear_lockout

        # Extract the first IP from X-Forwarded-For (client IP, not proxy IPs)
        forwarded_for = request.headers.get('X-Forwarded-For')
        if forwarded_for:
            ip_address = forwarded_for.split(',')[0].strip()
        else:
            ip_address = request.remote_addr

        print(f"[LOGIN] IP address: {ip_address}")

        lockout_status = check_lockout_status(username, ip_address)

        if lockout_status['locked']:
            return jsonify({
                'error': f'Account locked. Try again in {lockout_status["remaining_minutes"]} minutes.',
                'locked': True,
                'remaining_minutes': lockout_status['remaining_minutes']
            }), 429

        # Step 2: Authenticate with password
        success, role = authenticate_user(username, password)

        if not success:
            # ── STEP 3: Record failed attempt ──
            is_locked, duration, attempts = record_failed_attempt(username, ip_address)

            # ── DOGFOOD: Feed failed login to correlation engine ──
            if attempts >= 3:
                from datetime import datetime
                from src.event_severity import Event, EventType

                # Create a fake event that matches the real event format
                fake_event = Event(
                    source_ip=ip_address,
                    event_type=EventType.SSH_BRUTE_FORCE,
                    severity_base=40,
                    timestamp=datetime.now(),
                    raw_payload={"raw_line": f"Failed login brute force from {ip_address} for {username}"},
                    source="auth.log"
                )

                # Add to correlation engine
                correlation_engine.add_event(fake_event)
                correlation_engine.reclassify_window(ip_address)
                window_result = correlation_engine.evaluate_window(ip_address)
                dogfood_score = window_result['risk_score']

                print(f"[DOGFOOD] Login brute-force detected for {username} from {ip_address} (score: {dogfood_score})")

                # ── Manually add to incident history so it shows on dashboard ──
                with incident_lock:
                    global counter
                    counter += 1
                    dogfood_incident = {
                        'status': 'processed',
                        'incident_id': f'inc-{counter:05d}',
                        'event': {
                            'source_ip': ip_address,
                            'event_type': 'SSH_BRUTE_FORCE',
                            'severity': 40
                        },
                        'correlation_score': dogfood_score,
                        'band': 'WATCH' if dogfood_score < 50 else 'CONTAIN' if dogfood_score < 80 else 'CRITICAL',
                        'action': 'ALERT_ONLY',
                        'enforcement': {
                            'success': True,
                            'message': f'Dogfood: Login brute-force detected for {username}'
                        },
                        'known_malicious': False,
                        'mitre_technique': 'T1110',
                        'mitre_tactic': 'Credential Access',
                        'llm_reasoning': 'Brute-force detected against login page',
                        'llm_classification': 'SUSPICIOUS',
                        'llm_risk_score': dogfood_score,
                        'honeypot_reason': 'Not applicable',
                        'outcome': None,
                        'approved': False,
                        'denied': False,
                        'resolved': False,
                        'processed': False,
                        'notes': [],
                        'timestamp': datetime.now().isoformat()
                    }
                    incident_history.append(dogfood_incident)

                    # ── AUDIT: Dogfood incident ──
                    from dashboard.auth import log_audit
                    log_audit(
                        username="system",
                        role="system",
                        action='DOGFOOD_LOGIN_BRUTE_FORCE',
                        target=username,
                        details={
                            'source_ip': ip_address,
                            'attempts': attempts,
                            'risk_score': dogfood_score,
                            'band': 'WATCH' if dogfood_score < 50 else 'CONTAIN' if dogfood_score < 80 else 'CRITICAL'
                        },
                        status='success'
                    )

                    print(f"[DOGFOOD] Incident created: inc-{counter:05d} for {ip_address}")

            # ── AUDIT: Failed login ──
            from dashboard.auth import log_audit
            log_audit(
                username=username,
                role='unknown',
                action='LOGIN',
                target=None,
                details={'ip': ip_address, 'reason': 'Invalid credentials'},
                status='failed'
            )

            if is_locked:
                return jsonify({
                    'error': f'Too many failed attempts. Account locked for {duration} minutes.',
                    'locked': True,
                    'remaining_minutes': duration
                }), 429
            else:
                return jsonify({'error': 'Invalid credentials'}), 401

        # ── STEP 4: Clear lockout on successful login ──
        clear_lockout(username, ip_address)

        # Step 5: Get the user
        user = get_user_by_username(username)
        if not user:
            return jsonify({'error': 'User not found'}), 401

        # Step 6: Check MFA
        mfa_enabled = bool(user.get('totp_enabled', False))
        totp_secret = user.get('totp_secret')

        if mfa_enabled and totp_secret:
            # MFA is required
            if totp_code:
                from dashboard.mfa import verify_totp
                if not verify_totp(totp_secret, totp_code):
                    from dashboard.auth import log_audit
                    log_audit(
                        username=username,
                        role=role,
                        action='LOGIN',
                        target=None,
                        details={'ip': request.remote_addr, 'reason': 'Invalid TOTP code'},
                        status='failed'
                    )
                    return jsonify({'error': 'Invalid TOTP code'}), 401
            elif backup_code:
                from dashboard.auth import verify_mfa_backup_code
                if not verify_mfa_backup_code(username, backup_code):
                    from dashboard.auth import log_audit
                    log_audit(
                        username=username,
                        role=role,
                        action='LOGIN',
                        target=None,
                        details={'ip': request.remote_addr, 'reason': 'Invalid backup code'},
                        status='failed'
                    )
                    return jsonify({'error': 'Invalid backup code'}), 401
            else:
                return jsonify({'error': 'MFA required', 'mfa_required': True}), 401

            # MFA verified — create session
            session.pop('logged_in', None)
            session.pop('username', None)
            session.pop('role', None)
            session.pop('mfa_verified', None)
            session.pop('mfa_pending', None)

            session['logged_in'] = True
            session['username'] = username
            session['role'] = role
            session['mfa_verified'] = True
            session['mfa_pending'] = False
            session.permanent = True
            session.modified = True

            print(f"[LOGIN] DEBUG: mfa_verified = {session.get('mfa_verified')}")

            from dashboard.auth import log_audit
            log_audit(
                username=username,
                role=role,
                action='LOGIN',
                target=None,
                details={'ip': request.remote_addr},
                status='success'
            )

            return jsonify({
                'success': True,
                'message': 'Login successful',
                'role': role,
                'mfa_verified': True
            })

        else:
            # No MFA required
            session.pop('logged_in', None)
            session.pop('username', None)
            session.pop('role', None)
            session.pop('mfa_verified', None)
            session.pop('mfa_pending', None)

            session['logged_in'] = True
            session['username'] = username
            session['role'] = role
            session['mfa_verified'] = False
            session.permanent = True
            session.modified = True

            from dashboard.auth import log_audit
            log_audit(
                username=username,
                role=role,
                action='LOGIN',
                target=None,
                details={'ip': request.remote_addr, 'mfa_enabled': False},
                status='success'
            )

            return jsonify({
                'success': True,
                'message': 'Login successful (MFA not enabled)',
                'role': role,
                'mfa_verified': False
            })

    except Exception as e:
        print(f"[LOGIN] Exception: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': f'Server error: {str(e)}'}), 500

@app.route('/api/logout', methods=['POST'])
@login_required
def logout():
    """Log out the current user."""
    username = session.get('username')
    role = session.get('role')

    from dashboard.auth import log_audit
    log_audit(
        username=username,
        role=role,
        action='LOGOUT',
        target=None,
        details=None,
        status='success'
    )

    session.clear()
    return jsonify({'success': True})

@app.route('/api/check_auth', methods=['GET'])
def check_auth():
    if session.get('logged_in'):
        username = session.get('username')
        role = session.get('role')
        permissions = PERMISSIONS.get(role, {})
        mfa_verified = session.get('mfa_verified', False)
        mfa_pending = session.get('mfa_pending', False)

        # ── AUDIT ──
        from dashboard.auth import log_audit
        log_audit(
            username=username,
            role=role,
            action='CHECK_AUTH',
            target=None,
            details={'mfa_verified': mfa_verified},
            status='success'
        )

        return jsonify({
            'authenticated': True,
            'username': username,
            'role': role,
            'permissions': permissions,
            'mfa_verified': mfa_verified,
            'mfa_pending': mfa_pending,
            'mfa_required': mfa_pending and not mfa_verified
        })
    return jsonify({'authenticated': False}), 401

@app.route('/api/me', methods=['GET'])
@login_required
def get_current_user():
    username = session.get('username')
    role = session.get('role')
    permissions = PERMISSIONS.get(role, {})

    # ── AUDIT ──
    from dashboard.auth import log_audit
    log_audit(
        username=username,
        role=role,
        action='GET_ME',
        target=None,
        details=None,
        status='success'
    )

    return jsonify({
        'username': username,
        'role': role,
        'permissions': permissions
    })

@app.route('/api/stats')
@login_required
@mfa_verified_required
def stats():
    # ── AUDIT ──
    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='VIEW_STATS',
        target=None,
        details={'incident_count': len(incident_history)},
        status='success'
    )

    feedback_stats = feedback_loop.get_stats()
    return jsonify({
        'total_incidents': len(incident_history),
        'incident_history': incident_history[-50:],
        'feedback': feedback_stats
    })

@app.route('/api/pending_approvals', methods=['GET'])
@login_required
@mfa_verified_required
def get_pending_approvals():
    # ── AUDIT ──
    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='VIEW_PENDING_APPROVALS',
        target=None,
        details=None,
        status='success'
    )

    try:
        pending = []
        for inc in incident_history:
            if (inc.get('action') in ['ISOLATE_OR_HONEYPOT', 'ISOLATE', 'SHUTDOWN', 'HONEYPOT'] and
                not inc.get('approved', False) and
                not inc.get('denied', False) and
                not inc.get('processed', False)):
                pending.append({
                    'id': inc.get('incident_id'),
                    'action': inc.get('action'),
                    'target': inc.get('event', {}).get('source_ip', 'Unknown'),
                    'risk_score': inc.get('correlation_score', 0),
                    'timestamp': inc.get('timestamp')
                })
        return jsonify(pending)
    except Exception as e:
        logger.error(f"Error in get_pending_approvals: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/api/audit', methods=['GET'])
@login_required
def get_audit():
    username = session.get('username')
    role = session.get('role')

    # ── AUDIT: Only log if not filtering by audit actions ──
    action_filter = request.args.get('action')
    if action_filter != 'VIEW_AUDIT':
        from dashboard.auth import log_audit
        log_audit(
            username=username,
            role=role,
            action='VIEW_AUDIT',
            target=None,
            details={'filters': dict(request.args)},
            status='success'
        )

    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    if limit > 500:
        limit = 500

    from dashboard.auth import get_audit_logs
    logs = get_audit_logs(username, role, limit, offset)

    return jsonify({
        'logs': logs,
        'count': len(logs),
        'limit': limit,
        'offset': offset,
        'role': role
    })


@app.route('/api/audit/<action>', methods=['GET'])
@login_required
def get_audit_by_action(action):
    username = session.get('username')
    role = session.get('role')

    # ── Only log non-audit actions to avoid loops ──
    if action not in ['VIEW_AUDIT', 'VIEW_AUDIT_FILTERED']:
        from dashboard.auth import log_audit
        log_audit(
            username=username,
            role=role,
            action='VIEW_AUDIT_FILTERED',
            target=None,
            details={'action_filter': action},
            status='success'
        )

    from dashboard.auth import get_db_connection
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500

    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)

        query = """
            SELECT * FROM audit_log
            WHERE action = %s
        """
        params = [action]

        if role == 'super_admin':
            pass
        elif role == 'analyst':
            query += " AND role = 'read_only'"
        else:
            query += " AND username = %s"
            params.append(username)

        query += " ORDER BY created_at DESC LIMIT 100"

        cursor.execute(query, params)
        results = cursor.fetchall()
        conn.close()

        return jsonify({
            'logs': results,
            'count': len(results),
            'action': action
        })
    except Exception as e:
        conn.close()
        return jsonify({'error': str(e)}), 500

# ── Debug Routes ──────────────────────────────────────────────────────────

@app.route('/api/debug_session', methods=['GET'])
@login_required
def debug_session():
    return jsonify({
        'session': dict(session),
        'keys': list(session.keys()),
        'mfa_verified': session.get('mfa_verified', False),
        'logged_in': session.get('logged_in', False),
        'session_permanent': session.permanent if hasattr(session, 'permanent') else False
    })

@app.route('/api/debug', methods=['GET'])
@api_key_required
def debug():
    import pymysql
    import os
    result = {
        'env_vars': {
            'MYSQL_HOST': os.environ.get('MYSQL_HOST'),
            'MYSQL_USER': os.environ.get('MYSQL_USER'),
            'MYSQL_DATABASE': os.environ.get('MYSQL_DATABASE'),
            'MYSQL_PORT': os.environ.get('MYSQL_PORT'),
            'MYSQL_CA_CERT': os.environ.get('MYSQL_CA_CERT'),
        },
        'file_exists': {},
        'connection_attempt': {}
    }

    result['file_exists']['ca.pem'] = os.path.exists('ca.pem')
    result['file_exists']['cwd'] = os.getcwd()
    try:
        result['file_exists']['files'] = os.listdir('.')
    except:
        result['file_exists']['files'] = []

    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST', ''),
            user=os.environ.get('MYSQL_USER', ''),
            password=os.environ.get('MYSQL_PASSWORD', ''),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546) or 23546),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
        conn.close()
        result['connection_attempt']['success'] = True
    except Exception as e:
        result['connection_attempt']['success'] = False
        result['connection_attempt']['error'] = str(e)

    return jsonify(result)


@app.route('/api/debug_users', methods=['GET'])
@api_key_required
def debug_users():
    from dashboard.auth import get_db_connection
    import pymysql
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'error': 'Database connection failed'}), 500
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("""
            SELECT
                username,
                role,
                totp_enabled,
                CASE WHEN totp_secret IS NOT NULL AND totp_secret != '' THEN 1 ELSE 0 END as has_secret
            FROM users
        """)
        users = cursor.fetchall()
        conn.close()
        return jsonify({'users': users})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ── User Management Routes ──────────────────────────────────────────────

@app.route('/api/users', methods=['GET'])
@login_required
@mfa_verified_required
@permission_required('manage_users')
def list_users_route():
    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='VIEW_USERS',
        target=None,
        details=None,
        status='success'
    )
    return jsonify({'users': list_users()})

@app.route('/api/users', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('manage_users')
def create_user_route():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'analyst')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    success, msg = create_user(username, password, role)

    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='CREATE_USER',
        target=username,
        details={'role': role, 'success': success},
        status='success' if success else 'failed'
    )

    if success:
        return jsonify({'success': True, 'message': msg})
    return jsonify({'error': msg}), 400

@app.route('/api/users/<username>', methods=['DELETE'])
@login_required
@mfa_verified_required
@permission_required('manage_users')
def delete_user_route(username):
    success, msg = delete_user(username)

    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='DELETE_USER',
        target=username,
        details={'success': success},
        status='success' if success else 'failed'
    )

    if success:
        return jsonify({'success': True, 'message': msg})
    return jsonify({'error': msg}), 400

@app.route('/api/users/<username>/role', methods=['PUT'])
@login_required
@mfa_verified_required
@permission_required('manage_users')
def update_user_role_route(username):
    data = request.get_json()
    new_role = data.get('role')
    if not new_role:
        return jsonify({'error': 'Role required'}), 400
    success, msg = update_user_role(username, new_role)

    from dashboard.auth import log_audit
    log_audit(
        username=session.get('username'),
        role=session.get('role'),
        action='UPDATE_ROLE',
        target=username,
        details={'new_role': new_role, 'success': success},
        status='success' if success else 'failed'
    )

    if success:
        return jsonify({'success': True, 'message': msg})
    return jsonify({'error': msg}), 400


# ── API Routes ────────────────────────────────────────────────────────────

@app.route('/api/stats')
@login_required
@mfa_verified_required
def stats():
    feedback_stats = feedback_loop.get_stats()
    return jsonify({
        'total_incidents': len(incident_history),
        'incident_history': incident_history[-50:],
        'feedback': feedback_stats
    })

@app.route('/api/retrain', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('force_retrain')
@api_key_required
def force_retrain():
    try:
        result = feedback_loop.run_retraining()
        stats = feedback_loop.get_stats()

        from dashboard.auth import log_audit
        log_audit(
            username=session.get('username'),
            role=session.get('role'),
            action='FORCE_RETRAIN',
            target=None,
            details={'accuracy': stats.get('accuracy')},
            status='success' if result else 'failed'
        )

        return jsonify({
            'success': result,
            'feedback': stats,
            'message': 'Retraining completed' if result else 'Retraining failed or not triggered'
        })
    except Exception as e:
        logger.error(f"Error in force_retrain: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/api/process_log', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('validate_incidents')
def process_log():
    global counter
    username = session.get('username')
    role = session.get('role')

    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON data'}), 400
        log_line = data.get('log_line', '')
        if not log_line:
            return jsonify({'error': 'No log line'}), 400

        event = None
        event = parse_auth_log(log_line)
        if not event:
            event = parse_nginx_log(log_line)
        if not event:
            event = parse_port_scan_log(log_line)
        if not event:
            event = parse_network_traffic({"src_ip": "0.0.0.0", "dst_port": 0, "raw": log_line})
        if not event:
            return jsonify({'status': 'skipped', 'reason': 'Unrecognized log format'})

        window_events = correlation_engine._windows.get(event.source_ip, [])
        upgraded_event = classify_event(event, window_events + [event])
        event = upgraded_event

        correlation_engine.add_event(event)
        correlation_engine.reclassify_window(event.source_ip)
        window_result = correlation_engine.evaluate_window(event.source_ip)
        correlation_score = window_result['risk_score']

        intel_result = threat_intel.lookup(event.source_ip)
        known_malicious = intel_result.known_malicious

        band_result = get_band(correlation_score, known_malicious)

        mitre_map = {
            'SSH_BRUTE_FORCE': {'technique': 'T1110', 'tactic': 'Credential Access'},
            'PORT_SCAN': {'technique': 'T1046', 'tactic': 'Discovery'},
            'SQL_INJECTION': {'technique': 'T1190', 'tactic': 'Initial Access'},
            'MALICIOUS_WEB_REQUEST': {'technique': 'T1190', 'tactic': 'Initial Access'},
        }
        mitre = mitre_map.get(event.event_type, {'technique': 'Unknown', 'tactic': 'Unknown'})

        llm_reasoning = "No LLM reasoning available"
        llm_classification = "SUSPICIOUS"
        llm_risk_score = correlation_score
        llm_response = None

        if correlation_score >= 30:
            try:
                event_data = {
                    "source_ip": event.source_ip,
                    "event_type": event.event_type,
                    "risk_score": correlation_score,
                    "events": correlation_engine._windows.get(event.source_ip, [])
                }
                llm = LLMReasoner()
                llm_response = llm.reason(event_data)
                llm_reasoning = llm_response.reasoning
                llm_classification = llm_response.classification
                llm_risk_score = llm_response.risk_score
            except Exception as e:
                logger.error(f"LLM call failed: {str(e)}\n{traceback.format_exc()}")
                llm_reasoning = f"LLM call failed: {str(e)}"

        action = band_result.action
        needs_approval = band_result.needs_human_approval
        honeypot_reason = "Not applicable"

        if band_result.band == "CRITICAL":
            honeypot_decision = honeypot_router.decide(correlation_score, known_malicious)
            if honeypot_decision.should_route:
                action = "HONEYPOT"
                needs_approval = False
                honeypot_reason = honeypot_decision.reason
            else:
                honeypot_reason = honeypot_decision.reason

        enforcement_result = enforcement_engine.enforce(
            action, event.source_ip, correlation_score,
            f"Risk score {correlation_score} triggered {action}",
            needs_approval=needs_approval
        )

        if correlation_score >= 80:
            try:
                alert_service = MobileAlertService(
                    bot_token=os.environ.get('TELEGRAM_BOT_TOKEN'),
                    chat_id=os.environ.get('TELEGRAM_CHAT_ID')
                )
                alert_service.send_alert(
                    classification=llm_classification,
                    risk_score=int(correlation_score),
                    source_ip=event.source_ip,
                    mitre_tactic=mitre.get('tactic', 'Unknown'),
                    mitre_technique=mitre.get('technique', 'Unknown'),
                    action_taken=action,
                    reasoning=llm_reasoning
                )
            except Exception as e:
                logger.error(f"Mobile alert failed: {str(e)}")

        with incident_lock:
            counter += 1
            result = {
                'status': 'processed',
                'incident_id': f'inc-{counter:05d}',
                'event': {
                    'source_ip': event.source_ip,
                    'event_type': event.event_type,
                    'severity': event.severity_base
                },
                'correlation_score': correlation_score,
                'band': band_result.band,
                'action': action,
                'enforcement': {
                    'success': enforcement_result.success,
                    'message': enforcement_result.message
                },
                'known_malicious': known_malicious,
                'mitre_technique': mitre['technique'],
                'mitre_tactic': mitre['tactic'],
                'llm_reasoning': llm_reasoning,
                'llm_classification': llm_classification,
                'llm_risk_score': llm_risk_score,
                'honeypot_reason': honeypot_reason,
                'outcome': None,
                'approved': False,
                'denied': False,
                'resolved': False,
                'processed': False,
                'notes': [],
                'timestamp': datetime.now().isoformat()
            }
            incident_history.append(result)

        incident_obj = Incident(
            incident_id=result['incident_id'],
            source_ip=event.source_ip,
            event_type=event.event_type,
            risk_score=correlation_score,
            action_taken=action,
            timestamp=datetime.now()
        )
        if llm_response and hasattr(llm_response, 'risk_score'):
            incident_obj.llm_risk_score = llm_response.risk_score
        feedback_loop.add_incident(incident_obj)

        if llm_response and hasattr(llm_response, 'risk_score'):
            feedback_loop.check_divergence(
                incident_id=result['incident_id'],
                llm_risk_score=llm_response.risk_score,
                correlation_score=correlation_score
            )

        if feedback_loop.retrain_triggered:
            feedback_loop.run_retraining()

        from dashboard.auth import log_audit
        log_audit(
            username=username,
            role=role,
            action='PROCESS_LOG',
            target=result.get('incident_id'),
            details={
                'event_type': event.event_type,
                'risk_score': correlation_score,
                'band': band_result.band,
                'action': action
            },
            status='success'
        )

        return jsonify(result)

    except Exception as e:
        logger.error(f"Error in process_log: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/clear', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('clear_incidents')
def clear():
    global incident_history, counter

    username = session.get('username')
    role = session.get('role')
    count = len(incident_history)

    with incident_lock:
        incident_history.clear()
        counter = 0
        feedback_loop.incidents = []

    from dashboard.auth import log_audit
    log_audit(
        username=username,
        role=role,
        action='CLEAR_INCIDENTS',
        target=None,
        details={'incidents_cleared': count},
        status='success'
    )

    return jsonify({'success': True})


@app.route('/api/validate', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('validate_incidents')
def validate_incident():
    username = session.get('username')
    role = session.get('role')

    try:
        data = request.get_json()
        incident_id = data.get('incident_id')
        outcome = data.get('outcome')

        if outcome not in ['TRUE_POSITIVE', 'FALSE_POSITIVE', 'FALSE_NEGATIVE']:
            return jsonify({'error': 'Invalid outcome'}), 400

        for inc in incident_history:
            if inc.get('incident_id') == incident_id:
                inc['outcome'] = outcome
                inc['validated_at'] = datetime.now().isoformat()
                feedback_loop.validate_incident(incident_id, outcome)

                from dashboard.auth import log_audit
                log_audit(
                    username=username,
                    role=role,
                    action='VALIDATE_INCIDENT',
                    target=incident_id,
                    details={'outcome': outcome},
                    status='success'
                )

                return jsonify({'success': True, 'incident': inc})

        return jsonify({'error': 'Incident not found'}), 404
    except Exception as e:
        logger.error(f"Error in validate_incident: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/resolve', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('resolve_incidents')
def resolve_incident():
    username = session.get('username')
    role = session.get('role')

    try:
        data = request.get_json()
        incident_id = data.get('incident_id')

        for inc in incident_history:
            if inc.get('incident_id') == incident_id:
                inc['resolved'] = True
                inc['processed'] = True
                inc['resolved_at'] = datetime.now().isoformat()

                from dashboard.auth import log_audit
                log_audit(
                    username=username,
                    role=role,
                    action='RESOLVE_INCIDENT',
                    target=incident_id,
                    details=None,
                    status='success'
                )

                return jsonify({'success': True, 'incident': inc})

        return jsonify({'error': 'Incident not found'}), 404
    except Exception as e:
        logger.error(f"Error in resolve_incident: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/note', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('add_notes')
def add_note():
    username = session.get('username')
    role = session.get('role')

    try:
        data = request.get_json()
        incident_id = data.get('incident_id')
        note = data.get('note')

        if not note or len(note.strip()) == 0:
            return jsonify({'error': 'Note cannot be empty'}), 400

        for inc in incident_history:
            if inc.get('incident_id') == incident_id:
                if 'notes' not in inc:
                    inc['notes'] = []
                inc['notes'].append({'text': note, 'timestamp': datetime.now().isoformat()})

                from dashboard.auth import log_audit
                log_audit(
                    username=username,
                    role=role,
                    action='ADD_NOTE',
                    target=incident_id,
                    details={'note_preview': note[:50] + '...' if len(note) > 50 else note},
                    status='success'
                )

                return jsonify({'success': True, 'incident': inc})

        return jsonify({'error': 'Incident not found'}), 404
    except Exception as e:
        logger.error(f"Error in add_note: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/approve', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('approve_actions')
def approve_action():
    username = session.get('username')
    role = session.get('role')

    try:
        data = request.get_json()
        incident_id = data.get('incident_id')

        for inc in incident_history:
            if inc.get('incident_id') == incident_id:
                inc['approved'] = True
                inc['processed'] = True
                inc['approved_at'] = datetime.now().isoformat()

                from dashboard.auth import log_audit
                log_audit(
                    username=username,
                    role=role,
                    action='APPROVE_ACTION',
                    target=incident_id,
                    details=None,
                    status='success'
                )

                return jsonify({'success': True, 'incident': inc})

        return jsonify({'error': 'Incident not found'}), 404
    except Exception as e:
        logger.error(f"Error in approve_action: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/pending_approvals', methods=['GET'])
@login_required
@mfa_verified_required
def get_pending_approvals():
    try:
        pending = []
        for inc in incident_history:
            if (inc.get('action') in ['ISOLATE_OR_HONEYPOT', 'ISOLATE', 'SHUTDOWN', 'HONEYPOT'] and
                not inc.get('approved', False) and
                not inc.get('denied', False) and
                not inc.get('processed', False)):
                pending.append({
                    'id': inc.get('incident_id'),
                    'action': inc.get('action'),
                    'target': inc.get('event', {}).get('source_ip', 'Unknown'),
                    'risk_score': inc.get('correlation_score', 0),
                    'timestamp': inc.get('timestamp')
                })
        return jsonify(pending)
    except Exception as e:
        logger.error(f"Error in get_pending_approvals: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/api/deny/<approval_id>', methods=['POST'])
@login_required
@mfa_verified_required
@permission_required('approve_actions')
def deny_action(approval_id):
    username = session.get('username')
    role = session.get('role')

    try:
        for inc in incident_history:
            if inc.get('incident_id') == approval_id:
                inc['approved'] = False
                inc['denied'] = True
                inc['processed'] = True
                inc['denied_at'] = datetime.now().isoformat()

                from dashboard.auth import log_audit
                log_audit(
                    username=username,
                    role=role,
                    action='DENY_ACTION',
                    target=approval_id,
                    details=None,
                    status='success'
                )

                return jsonify({'success': True, 'incident': inc})

        return jsonify({'error': 'Incident not found'}), 404
    except Exception as e:
        logger.error(f"Error in deny_action: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Internal server error'}), 500


# ── AUDIT ROUTES ────────────────────────────────────────────────────────────
@app.route('/api/audit', methods=['GET'])
@login_required
def get_audit():
    """Get audit logs with role-based visibility and filters."""
    username = session.get('username')
    role = session.get('role')
    
    # Pagination
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)
    
    # ── FILTERS ──
    filters = {
        'action': request.args.get('action'),
        'target_user': request.args.get('target_user'),
        'status': request.args.get('status'),
        'date_from': request.args.get('date_from'),
        'date_to': request.args.get('date_to')
    }
    # Remove None values
    filters = {k: v for k, v in filters.items() if v}
    
    if limit > 500:
        limit = 500
    
    from dashboard.auth import get_audit_logs
    logs = get_audit_logs(username, role, limit, offset, filters)
    
    return jsonify({
        'logs': logs,
        'count': len(logs),
        'limit': limit,
        'offset': offset,
        'role': role,
        'filters': filters
    })

@app.route('/api/audit/<action>', methods=['GET'])
@login_required
def get_audit_by_action(action):
    username = session.get('username')
    role = session.get('role')

    from dashboard.auth import get_db_connection
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500

    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)

        query = """
            SELECT * FROM audit_log
            WHERE action = %s
        """
        params = [action]

        if role == 'super_admin':
            pass
        elif role == 'analyst':
            query += " AND role = 'read_only'"
        else:
            query += " AND username = %s"
            params.append(username)

        query += " ORDER BY created_at DESC LIMIT 100"

        cursor.execute(query, params)
        results = cursor.fetchall()
        conn.close()

        return jsonify({
            'logs': results,
            'count': len(results),
            'action': action
        })
    except Exception as e:
        conn.close()
        return jsonify({'error': str(e)}), 500


# ── TEMPORARY: Database Initialization ──────────────────────────────
@app.route('/api/init_db', methods=['GET'])
def init_db():
    """One-time database initialization with table listing."""
    import pymysql
    import os

    try:
        # Look for the SQL file in the docs folder
        sql_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'docs', 'agentgate_production.sql')
        with open(sql_path, 'r') as f:
            sql = f.read()

        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()

        # Execute the SQL file
        for statement in sql.split(';'):
            statement = statement.strip()
            if statement and not statement.startswith('--'):
                cursor.execute(statement)
        conn.commit()

        # ── NEW: Get list of tables ──
        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()
        table_list = [table[0] for table in tables]

        conn.close()

        # ── NEW: Return table list ──
        return jsonify({
            'status': 'success',
            'message': 'Database initialized successfully!',
            'tables': table_list,
            'table_count': len(table_list)
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'Error: {str(e)}'
        }), 500

@app.route('/api/migrate_mfa', methods=['GET'])
def migrate_mfa():
    import pymysql
    import os

    results = []
    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()

        columns = [
            ("totp_secret", "VARCHAR(255) NULL"),
            ("totp_enabled", "BOOLEAN DEFAULT FALSE"),
            ("backup_codes", "TEXT NULL"),
            ("mfa_setup_at", "TIMESTAMP NULL"),
            ("account_expiry", "TIMESTAMP NULL"),
            ("created_by", "VARCHAR(50) NULL"),
            ("break_glass_code", "VARCHAR(255) NULL")
        ]

        for col_name, col_def in columns:
            try:
                cursor.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
                results.append(f"✅ Added column: {col_name}")
            except Exception as e:
                if "Duplicate column" in str(e) or "already exists" in str(e):
                    results.append(f"⏭️ Column already exists: {col_name}")
                else:
                    results.append(f"❌ Error adding {col_name}: {str(e)}")

        conn.commit()
        conn.close()
        return "<br>".join(results)
    except Exception as e:
        return f"❌ Error: {str(e)}"


@app.route('/api/setup_user_mfa/<username>', methods=['GET'])
@login_required
def setup_user_mfa(username):
    """
    Set up MFA for a user.
    Users can set up their own MFA, or Super Admin can set up for others.
    """
    current_user = session.get('username')
    current_role = session.get('role')
    
    # Check: user is setting up their own MFA OR is Super Admin
    if current_user != username and current_role != 'super_admin':
        return jsonify({'error': 'Unauthorized — you can only set up your own MFA'}), 403
    
    from dashboard.auth import setup_mfa_for_user
    result = setup_mfa_for_user(username)
    return jsonify(result)

@app.route('/api/check_tables', methods=['GET'])
@api_key_required
def check_tables():
    import pymysql
    import os

    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()
        cursor.execute("SHOW TABLES LIKE 'login_attempts'")
        login_exists = cursor.fetchone() is not None

        cursor.execute("SHOW TABLES LIKE 'lockouts'")
        lockout_exists = cursor.fetchone() is not None

        conn.close()

        return jsonify({
            'login_attempts_exists': login_exists,
            'lockouts_exists': lockout_exists
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/create_lockout_tables', methods=['GET'])
@api_key_required
def create_lockout_tables():
    import pymysql
    import os

    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(50) NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                attempt_type VARCHAR(20) DEFAULT 'password',
                success BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_username (username),
                INDEX idx_ip_address (ip_address),
                INDEX idx_created_at (created_at)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS lockouts (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(50) NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                lockout_reason VARCHAR(50) NOT NULL,
                attempt_count INT DEFAULT 1,
                locked_until TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_username (username),
                INDEX idx_ip_address (ip_address),
                INDEX idx_locked_until (locked_until)
            )
        """)

        conn.commit()
        conn.close()
        return "✅ Lockout tables created successfully!"
    except Exception as e:
        return f"❌ Error: {str(e)}"


@app.route('/api/check_attempts', methods=['GET'])
@api_key_required
def check_attempts():
    import pymysql
    import os

    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM login_attempts")
        total = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM login_attempts WHERE username = 'admin'")
        admin_attempts = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM lockouts")
        lockouts = cursor.fetchone()[0]

        cursor.execute("SELECT username, ip_address, attempt_type, success, created_at FROM login_attempts ORDER BY created_at DESC LIMIT 5")
        recent = cursor.fetchall()

        conn.close()

        return jsonify({
            'total_attempts': total,
            'admin_attempts': admin_attempts,
            'lockouts': lockouts,
            'recent_attempts': [{
                'username': r[0],
                'ip': r[1],
                'type': r[2],
                'success': r[3],
                'time': str(r[4])
            } for r in recent]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/test_route', methods=['GET'])
def test_route():
    return jsonify({
        'status': 'running',
        'routes': [str(rule) for rule in app.url_map.iter_rules()]
    })


@app.route('/api/check_dogfood_audit', methods=['GET'])
@api_key_required
def check_dogfood_audit():
    """Check if dogfood audit logs exist."""
    import pymysql
    import os

    try:
        conn = pymysql.connect(
            host=os.environ.get('MYSQL_HOST'),
            user=os.environ.get('MYSQL_USER', 'avnadmin'),
            password=os.environ.get('MYSQL_PASSWORD'),
            database=os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            port=int(os.environ.get('MYSQL_PORT', 23546)),
            ssl={'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        )
        cursor = conn.cursor()

        # Check for dogfood entries
        cursor.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'DOGFOOD_LOGIN_BRUTE_FORCE'")
        dogfood_count = cursor.fetchone()[0]

        # Get the most recent audit entries
        cursor.execute("SELECT username, role, action, target, created_at FROM audit_log ORDER BY created_at DESC LIMIT 10")
        recent = cursor.fetchall()

        conn.close()

        return jsonify({
            'dogfood_count': dogfood_count,
            'recent_audit_entries': [{
                'username': r[0],
                'role': r[1],
                'action': r[2],
                'target': r[3],
                'time': str(r[4])
            } for r in recent]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)