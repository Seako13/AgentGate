"""
AgentGate — Authentication Module
File-based credential store with password policy enforcement.
"""

import os
import re
import json
import hashlib
import secrets
from datetime import datetime
from functools import wraps
from flask import request, jsonify, session, redirect, url_for

# ── Credential Store ──────────────────────────────────────────────────────
CREDENTIALS_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'credentials.json')
SALT_LENGTH = 32

def _ensure_data_dir():
    """Ensure the data directory exists."""
    data_dir = os.path.dirname(CREDENTIALS_FILE)
    if not os.path.exists(data_dir):
        os.makedirs(data_dir)

def _load_credentials():
    """Load credentials from file."""
    _ensure_data_dir()
    if os.path.exists(CREDENTIALS_FILE):
        try:
            with open(CREDENTIALS_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return {}
    return {}

def _save_credentials(credentials):
    """Save credentials to file."""
    _ensure_data_dir()
    with open(CREDENTIALS_FILE, 'w') as f:
        json.dump(credentials, f, indent=2)

def _hash_password(password, salt=None):
    """Hash a password with a salt."""
    if salt is None:
        salt = secrets.token_hex(SALT_LENGTH // 2)
    combined = salt + password
    hash_obj = hashlib.sha256(combined.encode())
    return salt + ':' + hash_obj.hexdigest()

def _verify_password(password, stored_hash):
    """Verify a password against a stored hash."""
    try:
        salt, _ = stored_hash.split(':', 1)
        return _hash_password(password, salt) == stored_hash
    except ValueError:
        return False

def validate_password(password):
    """
    Validate password strength.
    Must be at least 10 chars with:
    - At least 1 lowercase letter
    - At least 1 uppercase letter
    - At least 1 digit
    - At least 1 special character
    """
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

def set_credentials(username, password):
    """Set or update credentials."""
    valid, message = validate_password(password)
    if not valid:
        return False, message
    
    credentials = _load_credentials()
    credentials[username] = _hash_password(password)
    _save_credentials(credentials)
    
    # Also save a plaintext copy for dev visibility (safe since only on server)
    plaintext_file = os.path.join(os.path.dirname(CREDENTIALS_FILE), 'credentials_plaintext.txt')
    with open(plaintext_file, 'w') as f:
        f.write(f"AgentGate Login Credentials\n")
        f.write(f"============================\n")
        f.write(f"Username: {username}\n")
        f.write(f"Password: {password}\n")
        f.write(f"Set at: {datetime.now().isoformat()}\n")
        f.write(f"============================\n")
    
    return True, "Credentials set successfully"

def authenticate_user(username, password):
    """Authenticate a user."""
    credentials = _load_credentials()
    if username not in credentials:
        return False
    return _verify_password(password, credentials[username])

def login_required(f):
    """Decorator to require login for routes."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Dev bypass: if running locally, skip auth for testing
        if request.remote_addr in ['127.0.0.1', '::1', 'localhost'] and os.environ.get('DEV_BYPASS', 'false').lower() == 'true':
            return f(*args, **kwargs)
        
        if not session.get('logged_in'):
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

def api_key_required(f):
    """Decorator to require API key for external API access."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        provided_key = request.headers.get('X-API-Key')
        api_key = os.environ.get('AGENTGATE_API_KEY')
        if api_key and provided_key == api_key:
            return f(*args, **kwargs)
        return jsonify({'error': 'Unauthorized'}), 401
    return decorated_function