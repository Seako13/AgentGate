"""
AgentGate — Authentication Module (Aiven MySQL)
"""

import os
import re
import json
import bcrypt
import pymysql
from datetime import datetime
from functools import wraps
from flask import request, jsonify, session

# ── MySQL Configuration ──────────────────────────────────────────────────
DB_CONFIG = {
    'host': os.environ.get('MYSQL_HOST', 'mysql-183c5adc-seakomothowakgosi35-b4cb.h.aivencloud.com'),
    'user': os.environ.get('MYSQL_USER', 'avnadmin'),
    'password': os.environ.get('MYSQL_PASSWORD', ''),
    'database': os.environ.get('MYSQL_DATABASE', 'defaultdb'),
    'port': int(os.environ.get('MYSQL_PORT', 23546)),
    'ssl': {'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
}

# ── Updated ROLES ──
ROLES = ['super_admin', 'senior_analyst', 'analyst', 'read_only', 'lea_observer', 'system']

# ── Updated PERMISSIONS ──
PERMISSIONS = {
    'super_admin': {
        'view_incidents': True,
        'validate_incidents': True,
        'resolve_incidents': True,
        'approve_actions': True,
        'add_notes': True,
        'manage_users': True,
        'force_retrain': True,
        'clear_incidents': True,
        'view_settings': True,
        'change_settings': True,
        'view_audit_log': True,
        # New reporter permissions
        'submit_report': True,
        'review_report': True,
        'review_all_reports': True,
        'create_announcement': True,
        'approve_announcement': True,
        'view_insider_threats': True,
        'lockout_user': True
    },
    'senior_analyst': {
        'view_incidents': True,
        'validate_incidents': True,
        'resolve_incidents': True,
        'approve_actions': True,
        'add_notes': True,
        'manage_users': False,
        'force_retrain': False,
        'clear_incidents': False,
        'view_settings': True,
        'change_settings': False,
        'view_audit_log': True,
        # New reporter permissions
        'submit_report': True,
        'review_report': True,
        'review_all_reports': True,
        'create_announcement': True,
        'approve_announcement': False,
        'view_insider_threats': True,
        'lockout_user': True
    },
    'analyst': {
        'view_incidents': True,
        'validate_incidents': True,
        'resolve_incidents': True,
        'approve_actions': True,
        'add_notes': True,
        'manage_users': False,
        'force_retrain': False,
        'clear_incidents': False,
        'view_settings': True,
        'change_settings': False,
        'view_audit_log': False,
        # New reporter permissions
        'submit_report': True,
        'review_report': True,
        'review_all_reports': False,
        'create_announcement': True,
        'approve_announcement': False,
        'view_insider_threats': False,
        'lockout_user': False
    },
    'read_only': {
        'view_incidents': True,
        'validate_incidents': False,
        'resolve_incidents': False,
        'approve_actions': False,
        'add_notes': False,
        'manage_users': False,
        'force_retrain': False,
        'clear_incidents': False,
        'view_settings': True,
        'change_settings': False,
        'view_audit_log': False,
        # New reporter permissions
        'submit_report': True,
        'review_report': False,
        'review_all_reports': False,
        'create_announcement': False,
        'approve_announcement': False,
        'view_insider_threats': False,
        'lockout_user': False
    },
    'lea_observer': {
        'view_incidents': True,
        'validate_incidents': False,
        'resolve_incidents': False,
        'approve_actions': False,
        'add_notes': False,
        'manage_users': False,
        'force_retrain': False,
        'clear_incidents': False,
        'view_settings': False,
        'change_settings': False,
        'view_audit_log': True,
        # New reporter permissions
        'submit_report': False,
        'review_report': False,
        'review_all_reports': False,
        'create_announcement': False,
        'approve_announcement': False,
        'view_insider_threats': False,
        'lockout_user': False
    },
    'system': {
        'view_incidents': True,
        'validate_incidents': False,
        'resolve_incidents': False,
        'approve_actions': False,
        'add_notes': False,
        'manage_users': False,
        'force_retrain': False,
        'clear_incidents': False,
        'view_settings': False,
        'change_settings': False,
        'view_audit_log': False,
        'submit_report': False,
        'review_report': False,
        'review_all_reports': False,
        'create_announcement': False,
        'approve_announcement': False,
        'view_insider_threats': False,
        'lockout_user': False
    }
}
# ── Database Helpers ──────────────────────────────────────────────────────

def get_db_connection():
    if not os.environ.get('MYSQL_PASSWORD'):
        raise ValueError("MYSQL_PASSWORD environment variable is required but not set")
    try:
        conn = pymysql.connect(**DB_CONFIG)
        return conn
    except Exception as e:
        print(f"[DB] Connection error: {e}")
        return None

def init_db():
    conn = get_db_connection()
    if not conn:
        return
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            role VARCHAR(20) DEFAULT 'read_only',
            totp_secret VARCHAR(255) NULL,
            totp_enabled BOOLEAN DEFAULT FALSE,
            backup_codes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP NULL,
            mfa_setup_at TIMESTAMP NULL,
            account_expiry TIMESTAMP NULL,
            created_by VARCHAR(50) NULL,
            break_glass_code VARCHAR(255) NULL
        )
    """)
    conn.commit()
    conn.close()
    print("[DB] Aiven MySQL table initialized.")

# ── Password Helpers ──────────────────────────────────────────────────────

def _hash_password(password):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def _verify_password(password, stored_hash):
    try:
        return bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8'))
    except Exception:
        return False

def validate_password(password):
    if len(password) < 10:
        return False, "Password must be at least 10 characters long"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one digit"
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least one special character"
    return True, "Password is valid"

# ── User Management ──────────────────────────────────────────────────────

def create_user(username, password, role='analyst'):
    if role not in ROLES:
        return False, f"Invalid role. Must be one of: {', '.join(ROLES)}"
    
    valid, msg = validate_password(password)
    if not valid:
        return False, msg
    
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cursor = conn.cursor()
        hashed = _hash_password(password)
        
        # Generate TOTP secret for MFA
        import pyotp
        totp_secret = pyotp.random_base32()
        
        cursor.execute(
            """
            INSERT INTO users 
            (username, password, role, totp_secret, totp_enabled) 
            VALUES (%s, %s, %s, %s, %s)
            """,
            (username, hashed, role, totp_secret, 1)  # 1 = TRUE
        )
        conn.commit()
        conn.close()
        return True, f"User {username} created with role {role}. MFA is enabled."
    except Exception as e:
        conn.close()
        if 'Duplicate entry' in str(e):
            return False, "Username already exists"
        return False, f"Database error: {e}"

def get_user_by_username(username):
    conn = get_db_connection()
    if not conn:
        return None
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cursor.fetchone()
        conn.close()
        return user
    except Exception:
        conn.close()
        return None

def authenticate_user(username, password):
    user = get_user_by_username(username)
    if not user:
        return False, None
    if _verify_password(password, user['password']):
        # Update last_login
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET last_login = NOW() WHERE username = %s",
                (username,)
            )
            conn.commit()
            conn.close()
        return True, user['role']
    return False, None

def get_user_role(username):
    user = get_user_by_username(username)
    return user['role'] if user else 'read_only'

def users_exist():
    conn = get_db_connection()
    if not conn:
        return False
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        count = cursor.fetchone()[0]
        conn.close()
        return count > 0
    except Exception:
        conn.close()
        return False

def delete_user(username):
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE username = %s", (username,))
        result = cursor.fetchone()
        if not result:
            conn.close()
            return False, "User not found"
        role = result[0]
        if role == 'super_admin':
            cursor.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND username != %s",
                (username,)
            )
            other_super_admins = cursor.fetchone()[0]
            if other_super_admins == 0:
                conn.close()
                return False, "Cannot delete the last super_admin"
        cursor.execute("DELETE FROM users WHERE username = %s", (username,))
        conn.commit()
        conn.close()
        return True, f"User {username} deleted"
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}"

def update_user_role(username, new_role):
    if new_role not in ROLES:
        return False, f"Invalid role. Must be one of: {', '.join(ROLES)}"
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE username = %s", (username,))
        result = cursor.fetchone()
        if not result:
            conn.close()
            return False, "User not found"
        current_role = result[0]
        if current_role == 'super_admin' and new_role != 'super_admin':
            cursor.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND username != %s",
                (username,)
            )
            other_super_admins = cursor.fetchone()[0]
            if other_super_admins == 0:
                conn.close()
                return False, "Cannot demote the last super_admin"
        cursor.execute(
            "UPDATE users SET role = %s WHERE username = %s",
            (new_role, username)
        )
        conn.commit()
        conn.close()
        return True, f"User {username} role updated to {new_role}"
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}"

def list_users():
    conn = get_db_connection()
    if not conn:
        return []
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute(
            """
            SELECT username, role, totp_enabled, created_at, last_login 
            FROM users 
            ORDER BY created_at DESC
            """
        )
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception:
        conn.close()
        return []

def has_permission(username, permission):
    role = get_user_role(username)
    return PERMISSIONS.get(role, {}).get(permission, False)

def seed_admin_user():
    if not users_exist():
        print("[SEED] No users found. Creating admin user...")
        success, msg = create_user('admin', 'Admin123!@#', 'super_admin')
        if success:
            print("[SEED] Admin user created successfully")
        else:
            print(f"[SEED] Failed to create admin: {msg}")
    else:
        print("[SEED] Users already exist. Skipping seed.")

# ── MFA Functions ──────────────────────────────────────────────────────────

from dashboard.mfa import (
    generate_totp_secret,
    generate_qr_code,
    hash_backup_codes,
    generate_backup_codes,
    verify_totp,
    verify_backup_code
)

def setup_mfa_for_user(username: str) -> dict:
    """
    Set up MFA for a user.
    Requires: Super Admin privileges (checked in route)
    """
    conn = get_db_connection()
    if not conn:
        return {'error': 'Database connection failed'}
    
    try:
        secret = generate_totp_secret()
        backup_codes = generate_backup_codes(10)
        hashed_backup_codes = hash_backup_codes(backup_codes)
        
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE users 
            SET totp_secret = %s, 
                totp_enabled = 1, 
                backup_codes = %s,
                mfa_setup_at = NOW()
            WHERE username = %s
            """,
            (secret, json.dumps(hashed_backup_codes), username)
        )
        conn.commit()
        conn.close()
        
        qr_code = generate_qr_code(secret, username)
        
        # ── AUDIT: Log the MFA reset ──
        from dashboard.auth import log_audit  # Import here to avoid circular import
        from flask import session
        log_audit(
            username=session.get('username', 'system'),
            role=session.get('role', 'system'),
            action='MFA_RESET_BY_ADMIN',
            target=username,
            details={'action': 'MFA reset performed'},
            status='success'
        )
        
        return {
            'secret': secret,
            'qr_code': qr_code,
            'backup_codes': backup_codes,
            'message': 'MFA setup complete'
        }
    except Exception as e:
        conn.close()
        return {'error': str(e)}
def verify_mfa_for_user(username: str, code: str) -> bool:
    """Verify a TOTP code for a user."""
    user = get_user_by_username(username)
    if not user:
        return False
    secret = user.get('totp_secret')
    if not secret:
        return False
    return verify_totp(secret, code)

def verify_mfa_backup_code(username: str, code: str) -> bool:
    """Verify a backup code for a user."""
    user = get_user_by_username(username)
    if not user:
        return False
    hashed_codes = user.get('backup_codes')
    if not hashed_codes:
        return False
    if isinstance(hashed_codes, str):
        hashed_codes = json.loads(hashed_codes)
    is_valid, remaining_codes = verify_backup_code(code, hashed_codes)
    if is_valid:
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET backup_codes = %s WHERE username = %s",
                (json.dumps(remaining_codes), username)
            )
            conn.commit()
            conn.close()
        return True
    return False

def get_mfa_status_for_user(username: str) -> dict:
    """Get MFA status for a user."""
    user = get_user_by_username(username)
    if not user:
        return {'error': 'User not found'}
    return {
        'totp_enabled': user.get('totp_enabled', False),
        'totp_secret': bool(user.get('totp_secret')),
        'backup_codes': bool(user.get('backup_codes')),
        'mfa_setup_at': user.get('mfa_setup_at')
    }

# ── AUDIT LOGGING ──────────────────────────────────────────────────────────

def log_audit(username, role, action, target=None, details=None, status='success'):
    """
    Insert-only audit logging.
    """
    import pymysql
    import json
    from flask import request
    from dashboard.auth import DB_CONFIG
    
    print(f"[AUDIT] Attempting to log: {action} by {username}")  # ← DEBUG
    
    try:
        ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
        user_agent = request.headers.get('User-Agent', 'Unknown')
        
        print(f"[AUDIT] Connecting to DB...")  # ← DEBUG
        conn = pymysql.connect(**DB_CONFIG)
        cursor = conn.cursor()
        
        print(f"[AUDIT] Executing INSERT...")  # ← DEBUG
        cursor.execute(
            """
            INSERT INTO audit_log 
            (username, role, action, target, ip_address, user_agent, details, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                username,
                role,
                action,
                target,
                ip_address,
                user_agent,
                json.dumps(details) if details else None,
                status
            )
        )
        conn.commit()
        conn.close()
        print(f"[AUDIT] Successfully logged: {action} by {username}")  # ← DEBUG
        
    except Exception as e:
        print(f"[AUDIT] ERROR: {e}")  # ← DEBUG
        import traceback
        traceback.print_exc()


def get_audit_logs(username, role, limit=100, offset=0, filters=None):
    """
    Get audit logs with role-based visibility and optional filters.
    
    Filters:
        - action: filter by action type (LOGIN, CREATE_USER, etc.)
        - target_user: filter by target username
        - status: filter by status (success, failed)
        - date_from: filter by start date
        - date_to: filter by end date
    """
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        
        # Base query
        query = "SELECT * FROM audit_log WHERE 1=1"
        params = []
        
        # Role-based filtering
        if role == 'super_admin':
            pass  # See all
        elif role == 'analyst':
            query += " AND role = 'read_only'"
        else:
            query += " AND username = %s"
            params.append(username)
        
        # ── FILTERS ──
        if filters:
            if filters.get('action'):
                query += " AND action = %s"
                params.append(filters['action'])
            
            if filters.get('target_user'):
                query += " AND target = %s"
                params.append(filters['target_user'])
            
            if filters.get('status'):
                query += " AND status = %s"
                params.append(filters['status'])
            
            if filters.get('date_from'):
                query += " AND created_at >= %s"
                params.append(filters['date_from'])
            
            if filters.get('date_to'):
                query += " AND created_at <= %s"
                params.append(filters['date_to'])
        
        query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
        params.extend([limit, offset])
        
        cursor.execute(query, params)
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        conn.close()
        print(f"[AUDIT] Error fetching logs: {e}")
        return []                     


# ── LOCKOUT FUNCTIONS ──────────────────────────────────────────────────────

def get_lockout_duration(attempt_count: int) -> int:
    """
    Get lockout duration in minutes based on attempt count.
    Returns exponential backoff times.
    """
    if attempt_count <= 3:
        return 15
    elif attempt_count <= 6:
        return 30
    elif attempt_count <= 9:
        return 60
    else:
        return 120


def record_failed_attempt(username: str, ip_address: str, attempt_type: str = 'password'):
    """
    Record a failed login attempt and return lockout status.
    Returns: (is_locked, lockout_minutes, remaining_attempts)
    
    Lockout triggers on:
    1. 3+ attempts in 5 minutes (fast trigger)
    2. 5+ attempts in 1 hour (slow brute-force protection)
    """
    conn = get_db_connection()
    if not conn:
        return False, 0, 0
    
    try:
        cursor = conn.cursor()
        
        # ── INSERT the failed attempt ──
        cursor.execute(
            """
            INSERT INTO login_attempts 
            (username, ip_address, attempt_type, success) 
            VALUES (%s, %s, %s, %s)
            """,
            (username, ip_address, attempt_type, 0)
        )
        conn.commit()
        
        # ── CHECK lockout duration ──
        # Count attempts in the last 5 minutes (fast trigger)
        cursor.execute(
            """
            SELECT COUNT(*) FROM login_attempts 
            WHERE username = %s 
            AND ip_address = %s 
            AND success = 0 
            AND created_at > DATE_SUB(NOW(), INTERVAL 5 MINUTE)
            """,
            (username, ip_address)
        )
        fast_count = cursor.fetchone()[0]
        
        # Count attempts in the last 1 hour (slow trigger)
        cursor.execute(
            """
            SELECT COUNT(*) FROM login_attempts 
            WHERE username = %s 
            AND ip_address = %s 
            AND success = 0 
            AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
            """,
            (username, ip_address)
        )
        slow_count = cursor.fetchone()[0]
        
        # ── Check if already locked out ──
        cursor.execute(
            """
            SELECT locked_until FROM lockouts 
            WHERE username = %s 
            AND ip_address = %s 
            AND locked_until > NOW()
            ORDER BY locked_until DESC 
            LIMIT 1
            """,
            (username, ip_address)
        )
        existing_lockout = cursor.fetchone()
        
        if existing_lockout:
            conn.close()
            return True, 0, fast_count
        
        # ── DETERMINE if we need to lock out ──
        # Fast trigger: 3+ attempts in 5 minutes
        # Slow trigger: 5+ attempts in 1 hour
        if fast_count >= 3 or slow_count >= 5:
            # Get total attempts for tier calculation
            cursor.execute(
                """
                SELECT COUNT(*) FROM login_attempts 
                WHERE username = %s 
                AND ip_address = %s 
                AND success = 0 
                AND created_at > DATE_SUB(NOW(), INTERVAL 30 MINUTE)
                """,
                (username, ip_address)
            )
            total_attempts = cursor.fetchone()[0]
            
            tier = min(total_attempts, 10)
            duration = get_lockout_duration(tier)
            
            cursor.execute(
                """
                INSERT INTO lockouts 
                (username, ip_address, lockout_reason, attempt_count, locked_until)
                VALUES (%s, %s, %s, %s, DATE_ADD(NOW(), INTERVAL %s MINUTE))
                """,
                (username, ip_address, 'failed_password', tier, duration)
            )
            conn.commit()
            conn.close()
            return True, duration, fast_count
        
        conn.close()
        return False, 0, fast_count
        
    except Exception as e:
        conn.close()
        print(f"[LOCKOUT] Error recording failed attempt: {e}")
        return False, 0, 0

def check_lockout_status(username: str, ip_address: str) -> dict:
    """
    Check if a user/IP is currently locked out.
    Returns: {'locked': bool, 'remaining_minutes': int, 'reason': str}
    """
    conn = get_db_connection()
    if not conn:
        return {'locked': False, 'remaining_minutes': 0, 'reason': 'Database error'}
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT locked_until, lockout_reason, attempt_count 
            FROM lockouts 
            WHERE username = %s 
            AND ip_address = %s 
            AND locked_until > NOW()
            ORDER BY locked_until DESC 
            LIMIT 1
            """,
            (username, ip_address)
        )
        result = cursor.fetchone()
        conn.close()
        
        if result:
            locked_until = result[0]
            reason = result[1]
            attempt_count = result[2]
            remaining = (locked_until - datetime.now()).total_seconds() / 60
            remaining = max(0, int(remaining))
            
            return {
                'locked': True,
                'remaining_minutes': remaining,
                'reason': reason,
                'attempt_count': attempt_count
            }
        
        return {'locked': False, 'remaining_minutes': 0, 'reason': None}
        
    except Exception as e:
        conn.close()
        print(f"[LOCKOUT] Error checking lockout: {e}")
        return {'locked': False, 'remaining_minutes': 0, 'reason': 'Error'}


def clear_lockout(username: str, ip_address: str):
    """Clear any active lockout for a user/IP."""
    conn = get_db_connection()
    if not conn:
        return
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            DELETE FROM lockouts 
            WHERE username = %s 
            AND ip_address = %s
            """,
            (username, ip_address)
        )
        conn.commit()
        conn.close()
        print(f"[LOCKOUT] Cleared lockout for {username} from {ip_address}")
    except Exception as e:
        conn.close()
        print(f"[LOCKOUT] Error clearing lockout: {e}")


# ── Initialize Database ──────────────────────────────────────────────────
init_db()
# seed_admin_user()  # COMMENTED OUT — admins created manually

# ── Decorators ────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

def role_required(allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not session.get('logged_in'):
                return jsonify({'error': 'Authentication required'}), 401
            username = session.get('username')
            if not username:
                return jsonify({'error': 'Session expired'}), 401
            role = get_user_role(username)
            if role not in allowed_roles:
                return jsonify({'error': f'Role {role} not authorized. Required: {allowed_roles}'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def permission_required(permission):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not session.get('logged_in'):
                return jsonify({'error': 'Authentication required'}), 401
            username = session.get('username')
            if not username:
                return jsonify({'error': 'Session expired'}), 401
            role = get_user_role(username)
            if not role:
                return jsonify({'error': 'User role not found'}), 403
            if not PERMISSIONS.get(role, {}).get(permission, False):
                return jsonify({'error': f'Permission {permission} denied for role {role}'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def api_key_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        provided_key = request.headers.get('X-API-Key')
        api_key = os.environ.get('AGENTGATE_API_KEY')
        if api_key and provided_key == api_key:
            return f(*args, **kwargs)
        return jsonify({'error': 'Unauthorized'}), 401
    return decorated_function

def mfa_verified_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return jsonify({'error': 'Authentication required'}), 401
        if not session.get('mfa_verified', False):
            return jsonify({'error': 'MFA verification required'}), 401
        return f(*args, **kwargs)
    return decorated_function