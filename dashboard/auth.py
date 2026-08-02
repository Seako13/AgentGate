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

ROLES = ['super_admin', 'analyst', 'read_only', 'lea_observer']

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
        'view_audit_log': True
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
        'view_audit_log': False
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
        'view_audit_log': False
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
        'view_audit_log': True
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
    """Set up MFA for a user."""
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
    Insert-only audit logging using a dedicated database user.
    This function is called from every route that needs auditing.
    """
    import pymysql
    import json
    from flask import request
    
    try:
        # Use a dedicated DB connection with INSERT-only privileges
        AUDIT_DB_CONFIG = {
            'host': os.environ.get('MYSQL_HOST'),
            'user': os.environ.get('AUDIT_DB_USER', 'agentgate_audit'),
            'password': os.environ.get('AUDIT_DB_PASSWORD', os.environ.get('MYSQL_PASSWORD')),
            'database': os.environ.get('MYSQL_DATABASE', 'defaultdb'),
            'port': int(os.environ.get('MYSQL_PORT', 23546)),
            'ssl': {'ca': os.environ.get('MYSQL_CA_CERT', 'ca.pem')}
        }
        
        # Get IP and User-Agent from request
        ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
        user_agent = request.headers.get('User-Agent', 'Unknown')
        
        conn = pymysql.connect(**AUDIT_DB_CONFIG)
        cursor = conn.cursor()
        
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
        
    except Exception as e:
        # Fail silently — don't block operations for audit logging
        print(f"[AUDIT] Failed to log: {e}")
        print(f"[AUDIT] Action: {action}, User: {username}")


def get_audit_logs(username, role, limit=100, offset=0):
    """
    Get audit logs with role-based visibility.
    - Super Admin: sees all logs
    - Analyst: sees Read-Only user actions only
    - Read-Only: sees their own actions only
    - LEA Observer: sees their own actions only
    """
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        
        # Role-based filtering
        if role == 'super_admin':
            # See everything
            cursor.execute(
                """
                SELECT * FROM audit_log 
                ORDER BY created_at DESC 
                LIMIT %s OFFSET %s
                """,
                (limit, offset)
            )
        elif role == 'analyst':
            # See only Read-Only user actions
            cursor.execute(
                """
                SELECT * FROM audit_log 
                WHERE role = 'read_only' 
                ORDER BY created_at DESC 
                LIMIT %s OFFSET %s
                """,
                (limit, offset)
            )
        else:
            # See only their own actions
            cursor.execute(
                """
                SELECT * FROM audit_log 
                WHERE username = %s 
                ORDER BY created_at DESC 
                LIMIT %s OFFSET %s
                """,
                (username, limit, offset)
            )
        
        results = cursor.fetchall()
        conn.close()
        return results
    except Exception as e:
        conn.close()
        print(f"[AUDIT] Error fetching logs: {e}")
        return []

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