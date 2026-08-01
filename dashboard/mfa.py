"""
AgentGate — MFA Module (TOTP + Backup Codes)
"""

import os
import json
import bcrypt
import pyotp
import qrcode
from io import BytesIO
import base64
from datetime import datetime

# ── TOTP Helpers ──────────────────────────────────────────────────────────

def generate_totp_secret() -> str:
    """Generate a new TOTP secret key."""
    return pyotp.random_base32()

def get_totp_uri(secret: str, username: str, issuer: str = "AgentGate") -> str:
    """Generate the TOTP URI for QR code generation."""
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)

def generate_qr_code(secret: str, username: str) -> str:
    """Generate a QR code as base64 image string."""
    uri = get_totp_uri(secret, username)
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    return f"data:image/png;base64,{img_str}"

def verify_totp(secret: str, code: str) -> bool:
    """Verify a TOTP code against a secret."""
    if not secret or not code:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(code)

# ── Backup Codes ──────────────────────────────────────────────────────────

def generate_backup_codes(count: int = 10) -> list:
    """Generate a list of backup codes."""
    import secrets
    codes = []
    for _ in range(count):
        parts = []
        for _ in range(4):
            part = secrets.token_hex(2).upper()
            parts.append(part)
        codes.append("-".join(parts))
    return codes

def hash_backup_codes(codes: list) -> list:
    """Hash backup codes using bcrypt."""
    hashed = []
    for code in codes:
        salt = bcrypt.gensalt()
        hashed_code = bcrypt.hashpw(code.encode('utf-8'), salt).decode('utf-8')
        hashed.append(hashed_code)
    return hashed

def verify_backup_code(code: str, hashed_codes: list) -> tuple:
    """
    Verify a backup code against a list of hashed codes.
    Returns: (is_valid, remaining_codes)
    """
    if not hashed_codes:
        return False, []
    
    # Decode JSON if string
    if isinstance(hashed_codes, str):
        hashed_codes = json.loads(hashed_codes)
    
    for i, hashed_code in enumerate(hashed_codes):
        try:
            if bcrypt.checkpw(code.encode('utf-8'), hashed_code.encode('utf-8')):
                remaining = hashed_codes[:i] + hashed_codes[i+1:]
                return True, remaining
        except Exception:
            continue
    
    return False, hashed_codes

# ── Session Helpers ──────────────────────────────────────────────────────

def is_mfa_required(user_data: dict) -> bool:
    """Check if a user has MFA enabled."""
    return user_data.get('totp_enabled', False) if user_data else False

def is_mfa_verified(session: dict) -> bool:
    """Check if MFA is verified in the current session."""
    return session.get('mfa_verified', False)

def get_mfa_status(user_data: dict) -> dict:
    """Get MFA status for a user."""
    if not user_data:
        return {'enabled': False, 'setup': False}
    
    return {
        'enabled': user_data.get('totp_enabled', False),
        'setup': bool(user_data.get('totp_secret')),
        'backup_codes': bool(user_data.get('backup_codes'))
    }

def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    # ── ADD THIS ──
    if not code.isdigit() or len(code) != 6:
        return False
    # ─────────────
    totp = pyotp.TOTP(secret)
    return totp.verify(code)