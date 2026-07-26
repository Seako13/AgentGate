-- ============================================
-- AGENTGATE — TABLES ONLY (for Aiven)
-- ============================================

-- ── USERS ──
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
);

-- ── LOGIN ATTEMPTS ──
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
);

-- ── LOCKOUTS ──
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
);

-- ── AUDIT LOG ──
CREATE TABLE IF NOT EXISTS audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    role VARCHAR(20) NOT NULL,
    action VARCHAR(100) NOT NULL,
    target VARCHAR(100) NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent TEXT NULL,
    details JSON NULL,
    status VARCHAR(20) DEFAULT 'success',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_username (username),
    INDEX idx_action (action),
    INDEX idx_created_at (created_at),
    INDEX idx_ip_address (ip_address)
);

-- ── LEA AUDIT LOG ──
CREATE TABLE IF NOT EXISTS lea_audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    lea_username VARCHAR(50) NOT NULL,
    case_id VARCHAR(50) NOT NULL,
    action VARCHAR(100) NOT NULL,
    viewed_data JSON NULL,
    ip_address VARCHAR(45) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_case_id (case_id),
    INDEX idx_username (lea_username)
);

-- ── LEA REPORTS ──
CREATE TABLE IF NOT EXISTS lea_reports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    case_id VARCHAR(50) NOT NULL,
    incident_ids JSON NOT NULL,
    requested_by VARCHAR(50) NOT NULL,
    approved_by VARCHAR(50) NOT NULL,
    report_hash VARCHAR(64) NOT NULL,
    report_pdf VARCHAR(255) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NULL,
    INDEX idx_case_id (case_id),
    INDEX idx_requested_by (requested_by),
    INDEX idx_approved_by (approved_by)
);