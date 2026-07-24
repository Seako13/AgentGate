"""
AgentGate — Authentication & Authorization Module
RBAC with Super Admin, Analyst, and Read-Only roles.
"""

import os
import re
import json
import bcrypt
from datetime import datetime
from functools import wraps
from flask import request, jsonify, session

# ── Credential Store ──────────────────────────────────────────────────────
USERS_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'users.json')
ROLES = ['super_admin', 'analyst', 'read_only']

# ── Default Permissions ──────────────────────────────────────────────────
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
    }
}

def _ensure_data_dir():
    data_dir = os.path.dirname(USERS_FILE)
    if not os.path.exists(data_dir):
        os.makedirs(data_dir)

def _load_users():
    _ensure_data_dir()
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return {}
    return {}

def _save_users(users):
    _ensure_data_dir()
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)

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
    """Create a new user."""
    if role not in ROLES:
        return False, f"Invalid role. Must be one of: {', '.join(ROLES)}"
    
    users = _load_users()
    if username in users:
        return False, "Username already exists"
    
    valid, msg = validate_password(password)
    if not valid:
        return False, msg
    
    users[username] = {
        'password': _hash_password(password),
        'role': role,
        'created_at': datetime.now().isoformat(),
        'last_login': None
    }
    _save_users(users)
    return True, f"User {username} created with role {role}"

def authenticate_user(username, password):
    """Authenticate a user and return (success, role)."""
    users = _load_users()
    if username not in users:
        return False, None
    if _verify_password(password, users[username]['password']):
        users[username]['last_login'] = datetime.now().isoformat()
        _save_users(users)
        role = users[username].get('role', 'read_only')
        return True, role
    return False, None

def get_user_role(username):
    """Get a user's role from the database."""
    users = _load_users()
    if username in users:
        return users[username].get('role', 'read_only')
    return 'read_only'  # Default if user not found

def user_exists(username):
    users = _load_users()
    return username in users

def users_exist():
    users = _load_users()
    return len(users) > 0

def delete_user(username):
    users = _load_users()
    if username not in users:
        return False, "User not found"
    
    super_admins = [u for u, data in users.items() if data.get('role') == 'super_admin']
    if users[username].get('role') == 'super_admin' and len(super_admins) <= 1:
        return False, "Cannot delete the last super_admin"
    
    del users[username]
    _save_users(users)
    return True, f"User {username} deleted"

def update_user_role(username, new_role):
    if new_role not in ROLES:
        return False, f"Invalid role. Must be one of: {', '.join(ROLES)}"
    
    users = _load_users()
    if username not in users:
        return False, "User not found"
    
    if users[username].get('role') == 'super_admin' and new_role != 'super_admin':
        super_admins = [u for u, data in users.items() if data.get('role') == 'super_admin']
        if len(super_admins) <= 1:
            return False, "Cannot demote the last super_admin"
    
    users[username]['role'] = new_role
    _save_users(users)
    return True, f"User {username} role updated to {new_role}"

def list_users():
    users = _load_users()
    return [{'username': u, 'role': data.get('role'), 'created_at': data.get('created_at'), 'last_login': data.get('last_login')} for u, data in users.items()]

def has_permission(username, permission):
    role = get_user_role(username)
    if not role:
        return False
    return PERMISSIONS.get(role, {}).get(permission, False)

# ── Decorators ────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

def role_required(allowed_roles):
    """Decorator to require a specific role — checks database directly."""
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
    """Decorator to require a specific permission — checks database directly."""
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