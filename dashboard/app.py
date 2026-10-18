"""
AgentGate — Backend API Server (Aiven MySQL)
"""

from dashboard.reporter import (
    submit_report, get_pending_reports, review_report,
    get_insider_threats, create_announcement,
    submit_for_approval, approve_announcement,
    get_announcements, get_pending_announcements
)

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
    return send_from_directory(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend', 'pages'), 'index.html')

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

# ── Rate limit callback ──
def rate_limit_callback(limit):
    """Return JSON when rate limit is exceeded."""
    return jsonify({
        'error': 'Too many requests. Please try again later.',
        'message': 'Rate limit exceeded. Please wait a moment before trying again.'
    }), 429

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute", on_breach=rate_limit_callback)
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

@app.route('/api/break-glass', methods=['POST'])
def break_glass():
    """
    Emergency Super Admin MFA recovery using a one-time break-glass code.
    """
    data = request.get_json()
    username = data.get('username')
    break_glass_code = data.get('break_glass_code')
    
    if not username or not break_glass_code:
        return jsonify({'error': 'Username and break-glass code required'}), 400
    
    user = get_user_by_username(username)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Verify break-glass code
    import bcrypt
    stored_code = user.get('break_glass_code')
    if not stored_code or not bcrypt.checkpw(break_glass_code.encode('utf-8'), stored_code.encode('utf-8')):
        return jsonify({'error': 'Invalid break-glass code'}), 401
    
    # Reset MFA (generate new secret)
    from dashboard.auth import setup_mfa_for_user
    result = setup_mfa_for_user(username)
    
    # Invalidate break-glass code after use
    conn = get_db_connection()
    if conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET break_glass_code = NULL WHERE username = %s",
            (username,)
        )
        conn.commit()
        conn.close()
    
    # ── AUDIT ──
    from dashboard.auth import log_audit
    log_audit(
        username=username,
        role='super_admin',
        action='BREAK_GLASS_USED',
        target=username,
        details={'action': 'Break-glass MFA recovery used'},
        status='success'
    )
    
    return jsonify({
        'success': True,
        'message': 'Break-glass code accepted. MFA reset. Please set up new MFA.',
        'secret': result.get('secret'),
        'qr_code': result.get('qr_code'),
        'backup_codes': result.get('backup_codes')
    })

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


@app.route('/api/setup_user_mfa/<username>', methods=['GET'])
@login_required
@permission_required('manage_users')
def setup_user_mfa(username):
    """
    Set up MFA for a user.
    Super Admin only.
    Prevents resetting another Super Admin's MFA.
    """
    current_user = session.get('username')
    current_role = session.get('role')
    
    # ── Prevent Super Admin from resetting other Super Admins ──
    target_user = get_user_by_username(username)
    if not target_user:
        return jsonify({'error': 'User not found'}), 404
    
    if target_user.get('role') == 'super_admin' and current_user != username:
        # Log the attempt
        from dashboard.auth import log_audit
        log_audit(
            username=current_user,
            role=current_role,
            action='MFA_RESET_ATTEMPT_BLOCKED',
            target=username,
            details={'reason': 'Cannot reset another Super Admin\'s MFA'},
            status='failed'
        )
        return jsonify({
            'error': 'Cannot reset MFA for another Super Admin. Use break-glass procedure.'
        }), 403
    
    from dashboard.auth import setup_mfa_for_user
    result = setup_mfa_for_user(username)
    return jsonify(result)

# ── LEA REPORT ROUTES ────────────────────────────────────────────────────

@app.route('/api/lea/report', methods=['POST'])
@login_required
@permission_required('view_audit_log')
def generate_lea_report():
    """
    Generate a tamper-evident LEA report.
    Super Admin must approve, LEA can request.
    """
    data = request.get_json()
    case_id = data.get('case_id')
    incident_ids = data.get('incident_ids', [])
    
    if not case_id or not incident_ids:
        return jsonify({'error': 'case_id and incident_ids required'}), 400
    
    username = session.get('username')
    role = session.get('role')
    
    # ── Only Super Admin can approve ──
    if role != 'super_admin':
        return jsonify({'error': 'Only Super Admin can generate LEA reports'}), 403
    
    try:
        # Fetch incidents
        incidents = []
        for inc in incident_history:
            if inc.get('incident_id') in incident_ids:
                incidents.append(inc)
        
        # Generate report
        import hashlib
        import json
        from datetime import datetime
        
        report_data = {
            'case_id': case_id,
            'generated_at': datetime.now().isoformat(),
            'generated_by': username,
            'incidents': incidents,
            'incident_count': len(incidents)
        }
        
        # Generate SHA-256 hash for tamper evidence
        report_json = json.dumps(report_data, sort_keys=True, default=str)
        report_hash = hashlib.sha256(report_json.encode()).hexdigest()
        report_data['report_hash'] = report_hash
        
        # ── AUDIT: Report generation ──
        from dashboard.auth import log_audit
        log_audit(
            username=username,
            role=role,
            action='LEA_REPORT_GENERATED',
            target=case_id,
            details={'incident_count': len(incidents), 'report_hash': report_hash[:8]},
            status='success'
        )
        
        return jsonify({
            'success': True,
            'report': report_data,
            'report_hash': report_hash,
            'message': 'Report generated successfully'
        })
        
    except Exception as e:
        logger.error(f"Error generating LEA report: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/lea/reports', methods=['GET'])
@login_required
@permission_required('view_audit_log')
def list_lea_reports():
    """List all generated LEA reports (Super Admin only)."""
    if session.get('role') != 'super_admin':
        return jsonify({'error': 'Unauthorized'}), 403
    
    # In production, store reports in a database table
    # For now, return a placeholder
    return jsonify({
        'reports': [],
        'message': 'Report storage not yet implemented. Check audit_log for LEA_REPORT_GENERATED entries.'
    })


# ── TEST ROUTES ────────────────────────────────────────────────────────────

@app.route('/api/test/login', methods=['POST'])
@login_required
@permission_required('manage_users')
def test_login():
    """Test login flow."""
    results = {}
    
    # Test 1: Wrong password
    try:
        response = requests.post(
            f"{request.host_url}api/login",
            json={"username": "admin", "password": "wrong"}
        )
        results['wrong_password'] = response.status_code == 401
    except:
        results['wrong_password'] = False
    
    # Test 2: Correct password
    try:
        response = requests.post(
            f"{request.host_url}api/login",
            json={"username": "admin", "password": "Admin123!@#"}
        )
        results['correct_password'] = response.status_code == 200
    except:
        results['correct_password'] = False
    
    if all(results.values()):
        return jsonify({'success': True, 'message': 'Login flow working', 'details': results})
    return jsonify({'success': False, 'error': 'Login flow failed', 'details': results})

@app.route('/api/test/process_log', methods=['POST'])
@login_required
@permission_required('manage_users')
def test_process_log():
    """Test log processing — creates REAL incidents."""
    global incident_history, counter
    
    logs = [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.99 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.100 port 22 ssh2",
        "10.10.10.200 - - [15/Jun/2026:14:32:16 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
    ]
    
    from src.event_severity import parse_auth_log, parse_nginx_log, parse_port_scan_log
    
    incidents_created = []
    for log in logs:
        event = parse_auth_log(log)
        if not event:
            event = parse_nginx_log(log)
        if not event:
            event = parse_port_scan_log(log)
        if event:
            # ── Process through correlation engine ──
            correlation_engine.add_event(event)
            correlation_engine.reclassify_window(event.source_ip)
            window_result = correlation_engine.evaluate_window(event.source_ip)
            correlation_score = window_result['risk_score']
            
            # ── Create real incident ──
            with incident_lock:
                counter += 1
                incident = {
                    'status': 'processed',
                    'incident_id': f'inc-{counter:05d}',
                    'event': {
                        'source_ip': event.source_ip,
                        'event_type': event.event_type,
                        'severity': event.severity_base
                    },
                    'correlation_score': correlation_score,
                    'band': 'WATCH' if correlation_score < 50 else 'CONTAIN' if correlation_score < 80 else 'CRITICAL',
                    'action': 'ALERT_ONLY',
                    'enforcement': {'success': True, 'message': 'Test incident created'},
                    'known_malicious': False,
                    'mitre_technique': 'T1110',
                    'mitre_tactic': 'Credential Access',
                    'llm_reasoning': 'Test incident generated from test suite',
                    'llm_classification': 'SUSPICIOUS',
                    'llm_risk_score': correlation_score,
                    'honeypot_reason': 'Not applicable',
                    'outcome': None,
                    'approved': False,
                    'denied': False,
                    'resolved': False,
                    'processed': False,
                    'notes': [],
                    'timestamp': datetime.now().isoformat()
                }
                incident_history.append(incident)
                incidents_created.append(incident['incident_id'])
    
    return jsonify({
        'success': True,
        'message': f'Created {len(incidents_created)} real incidents',
        'incident_ids': incidents_created,
        'dashboard_url': '/pages/dashboard.html'
    })

@app.route('/api/test/demo_attack', methods=['POST'])
@login_required
@permission_required('manage_users')
def demo_attack():
    """Generate a complete demo attack — creates MULTIPLE real incidents."""
    global incident_history, counter
    
    demo_logs = [
        # Phase 1: Single failed login (Informational)
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        
        # Phase 2: 5 failed logins (Watch)
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.5 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.5 port 22 ssh2",
        
        # Phase 3: Port scan (Discovery)
        "10.10.10.5 - - [15/Jun/2026:14:32:26 +0000] \"GET /admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.5 - - [15/Jun/2026:14:32:31 +0000] \"GET /wp-admin HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.5 - - [15/Jun/2026:14:32:36 +0000] \"GET /config HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.5 - - [15/Jun/2026:14:32:41 +0000] \"GET /backup HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        "10.10.10.5 - - [15/Jun/2026:14:32:46 +0000] \"GET /.env HTTP/1.1\" 404 196 \"-\" \"nmap/7.94\"",
        
        # Phase 4: SQL injection (Critical)
        "10.10.10.5 - - [15/Jun/2026:14:32:51 +0000] \"GET /login.php?user=admin' OR '1'='1 HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"",
    ]
    
    from src.event_severity import parse_auth_log, parse_nginx_log, parse_port_scan_log, parse_network_traffic
    
    created = []
    for log in demo_logs:
        event = parse_auth_log(log)
        if not event:
            event = parse_nginx_log(log)
        if not event:
            event = parse_port_scan_log(log)
        if not event:
            event = parse_network_traffic({"src_ip": "10.10.10.5", "dst_port": 443, "raw": log})
        if event:
            correlation_engine.add_event(event)
            correlation_engine.reclassify_window(event.source_ip)
            window_result = correlation_engine.evaluate_window(event.source_ip)
            correlation_score = window_result['risk_score']
            
            with incident_lock:
                counter += 1
                incident = {
                    'status': 'processed',
                    'incident_id': f'inc-{counter:05d}',
                    'event': {
                        'source_ip': event.source_ip,
                        'event_type': event.event_type,
                        'severity': event.severity_base
                    },
                    'correlation_score': correlation_score,
                    'band': 'INFORMATIONAL' if correlation_score < 20 else 'WATCH' if correlation_score < 50 else 'CONTAIN' if correlation_score < 80 else 'CRITICAL',
                    'action': 'LOG_ONLY' if correlation_score < 20 else 'ALERT_ONLY' if correlation_score < 50 else 'BLOCK_OR_REVOKE' if correlation_score < 80 else 'ISOLATE_OR_HONEYPOT',
                    'enforcement': {'success': True, 'message': 'Demo attack incident'},
                    'known_malicious': False,
                    'mitre_technique': 'T1110' if event.event_type == 'SSH_BRUTE_FORCE' else 'T1046' if event.event_type == 'PORT_SCAN' else 'T1190',
                    'mitre_tactic': 'Credential Access' if event.event_type == 'SSH_BRUTE_FORCE' else 'Discovery' if event.event_type == 'PORT_SCAN' else 'Initial Access',
                    'llm_reasoning': 'Demo attack incident from test suite',
                    'llm_classification': 'SUSPICIOUS',
                    'llm_risk_score': correlation_score,
                    'honeypot_reason': 'Not applicable',
                    'outcome': None,
                    'approved': False,
                    'denied': False,
                    'resolved': False,
                    'processed': False,
                    'notes': [],
                    'timestamp': datetime.now().isoformat()
                }
                incident_history.append(incident)
                created.append(incident['incident_id'])
    
    return jsonify({
        'success': True,
        'message': f'🔥 Demo attack created {len(created)} real incidents! Check the Dashboard.',
        'incident_ids': created,
        'total_incidents': len(incident_history),
        'dashboard_url': '/pages/dashboard.html'
    })


# ── REPORTER ROUTES ──────────────────────────────────────────────────────

@app.route('/api/reporter/submit', methods=['POST'])
@login_required
@permission_required('submit_report')
def reporter_submit():
    """Submit a report."""
    data = request.get_json()
    report_type = data.get('report_type')
    content = data.get('content')
    
    if not report_type or not content:
        return jsonify({'error': 'Report type and content required'}), 400
    
    if report_type not in ['LINK', 'MEDIA', 'EMAIL', 'OTHER']:
        return jsonify({'error': 'Invalid report type'}), 400
    
    username = session.get('username')
    success, message, report_id = submit_report(username, report_type, content)
    
    if success:
        return jsonify({'success': True, 'message': message, 'report_id': report_id})
    return jsonify({'error': message}), 400


@app.route('/api/reporter/reports', methods=['GET'])
@login_required
@permission_required('submit_report')
def reporter_my_reports():
    """Get current user's reports."""
    username = session.get('username')
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Database connection failed'}), 500
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute(
            "SELECT * FROM reporter_reports WHERE reporter_username = %s ORDER BY created_at DESC",
            (username,)
        )
        reports = cursor.fetchall()
        conn.close()
        return jsonify({'reports': reports})
    except Exception as e:
        conn.close()
        return jsonify({'error': str(e)}), 500


# ── REVIEW ROUTES ─────────────────────────────────────────────────────────

@app.route('/api/reports/pending', methods=['GET'])
@login_required
@permission_required('review_report')
def pending_reports():
    """Get pending reports (role-filtered)."""
    username = session.get('username')
    role = session.get('role')
    reports = get_pending_reports(username, role)
    return jsonify({'reports': reports})


@app.route('/api/reports/review', methods=['POST'])
@login_required
@permission_required('review_report')
def review_report_route():
    """Review a report."""
    data = request.get_json()
    report_id = data.get('report_id')
    status = data.get('status')
    notes = data.get('notes')
    
    if not report_id or not status:
        return jsonify({'error': 'Report ID and status required'}), 400
    
    username = session.get('username')
    role = session.get('role')
    success, message = review_report(report_id, username, role, status, notes)
    
    if success:
        return jsonify({'success': True, 'message': message})
    return jsonify({'error': message}), 400


# ── INSIDER THREAT ROUTES ─────────────────────────────────────────────────

@app.route('/api/insider-threats', methods=['GET'])
@login_required
@permission_required('view_insider_threats')
def insider_threats_route():
    """Get flagged insider threats."""
    threats = get_insider_threats()
    return jsonify({'threats': threats})


# ── ANNOUNCEMENT ROUTES ───────────────────────────────────────────────────

@app.route('/api/announcements', methods=['GET'])
@login_required
def announcements_route():
    """Get published announcements."""
    announcements = get_announcements(active_only=True)
    return jsonify({'announcements': announcements})


@app.route('/api/announcements/create', methods=['POST'])
@login_required
@permission_required('create_announcement')
def create_announcement_route():
    """Create a draft announcement."""
    data = request.get_json()
    title = data.get('title')
    content = data.get('content')
    priority = data.get('priority', 'INFO')
    
    if not title or not content:
        return jsonify({'error': 'Title and content required'}), 400
    
    username = session.get('username')
    success, message, ann_id = create_announcement(username, title, content, priority)
    
    if success:
        return jsonify({'success': True, 'message': message, 'announcement_id': ann_id})
    return jsonify({'error': message}), 400


@app.route('/api/announcements/pending', methods=['GET'])
@login_required
@permission_required('approve_announcement')
def pending_announcements_route():
    """Get announcements pending approval."""
    announcements = get_pending_announcements()
    return jsonify({'announcements': announcements})


@app.route('/api/announcements/submit/<int:announcement_id>', methods=['POST'])
@login_required
@permission_required('create_announcement')
def submit_announcement_route(announcement_id):
    """Submit draft for approval."""
    username = session.get('username')
    success, message = submit_for_approval(announcement_id, username)
    
    if success:
        return jsonify({'success': True, 'message': message})
    return jsonify({'error': message}), 400


@app.route('/api/announcements/approve/<int:announcement_id>', methods=['POST'])
@login_required
@permission_required('approve_announcement')
def approve_announcement_route(announcement_id):
    """Approve and publish an announcement."""
    username = session.get('username')
    success, message = approve_announcement(announcement_id, username)
    
    if success:
        return jsonify({'success': True, 'message': message})
    return jsonify({'error': message}), 400

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)