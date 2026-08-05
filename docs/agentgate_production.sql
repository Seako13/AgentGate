-- ============================================
-- AGENTGATE — TABLES ONLY (for Aiven)
-- ============================================

-- ── USERS ──

USE defaultdb;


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

USE defaultdb;

-- 1. Check if audit_log exists
SHOW TABLES LIKE 'audit_log';

-- 2. Check if agentgate_audit user exists
SELECT User FROM mysql.user WHERE User = 'agentgate_audit';

-- 3. Create the audit user (if it doesn't exist)
CREATE USER IF NOT EXISTS 'agentgate_audit'@'%' IDENTIFIED BY 'AuditDB_P@ssw0rd!2026';

-- 4. Grant INSERT permission on audit_log
GRANT INSERT ON defaultdb.audit_log TO 'agentgate_audit'@'%';

-- 5. Verify grants
SHOW GRANTS FOR 'agentgate_audit'@'%';

-- 6. Test: Insert a test entry
INSERT INTO audit_log (username, role, action, ip_address) 
VALUES ('test', 'test', 'TEST', '127.0.0.1');

-- 7. Verify it worked
SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 5;

USE defaultdb;
SELECT * FROM audit_log WHERE action = 'DELETE_USER' ORDER BY created_at DESC;

USE defaultdb;
SELECT username, totp_secret, totp_enabled FROM users WHERE username = 'admin';

SELECT * FROM audit_log WHERE action = 'DELETE_USER' ORDER BY created_at DESC;
SHOW TABLES LIKE 'audit_log';
DESCRIBE audit_log;
-- Check grants for agentgate_audit
SHOW GRANTS FOR 'agentgate_audit'@'%';

-- If missing, grant INSERT permission
GRANT INSERT ON defaultdb.audit_log TO 'agentgate_audit'@'%';
FLUSH PRIVILEGES;
SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 5;