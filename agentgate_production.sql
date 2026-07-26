-- ============================================
-- AGENTGATE — COMPLETE DATABASE SCHEMA
-- Version: 1.0 (defaultdb version)
-- Date: 2026-07-26
-- Description: Full production schema designed to
--              be created directly in the 'defaultdb'
--              database on Aiven. Includes MFA,
--              audit logging, LEA support, and
--              exponential backoff lockouts.
-- ============================================

-- ── 1. USE EXISTING DATABASE ──────────────
USE defaultdb;

-- ============================================
-- 2. CLEANUP (OPTIONAL, for a fresh start)
-- ============================================
-- WARNING: This will delete existing tables and their data.
-- Only run these commands if you are starting over.
-- ============================================

DROP TABLE IF EXISTS lea_reports;
DROP TABLE IF EXISTS lea_audit_log;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS lockouts;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS users;

-- ============================================
-- 3. CORE TABLES
-- ============================================

-- 3.1 USERS TABLE (Core)
-- Stores all user accounts with MFA and LEA support.
-- Passwords and break-glass codes are bcrypt-hashed.
-- MFA is enforced for all users via TOTP.
CREATE TABLE users (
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

-- 3.2 LOGIN ATTEMPTS TABLE
-- Tracks all authentication attempts for lockout decisions.
CREATE TABLE login_attempts (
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

-- 3.3 LOCKOUTS TABLE
-- Implements exponential backoff lockouts.
-- Attempt count determines lockout duration:
-- 1-3: 15 min | 4-6: 30 min | 7-9: 60 min | 10+: 120 min
CREATE TABLE lockouts (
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

-- 3.4 AUDIT LOG TABLE (Insert-Only)
-- Tamper-evident audit trail with structured JSON.
-- This table is insert-only — no updates or deletes.
CREATE TABLE audit_log (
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

-- 3.5 LEA AUDIT LOG TABLE
-- Separately tracks Law Enforcement Observer actions.
-- Legal separation ensures compliance with data protection laws.
CREATE TABLE lea_audit_log (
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

-- 3.6 LEA REPORTS TABLE
-- Stores legal reports generated for LEA requests.
-- Reports include a SHA-256 hash for tamper evidence.
CREATE TABLE lea_reports (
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

-- ============================================
-- 4. DATABASE USERS & PERMISSIONS
-- ============================================
-- WARNING: Replace <choose_strong_password> with actual passwords.
-- ============================================

-- 4.1 Application User (Read/Write)
-- Used for normal app operations. Cannot delete audit logs.
CREATE USER IF NOT EXISTS 'agentgate_app'@'%' IDENTIFIED BY '<choose_strong_password>';
GRANT SELECT, INSERT, UPDATE ON users TO 'agentgate_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON login_attempts TO 'agentgate_app'@'%';
GRANT SELECT, INSERT, DELETE ON lockouts TO 'agentgate_app'@'%';
GRANT SELECT, INSERT, UPDATE ON lea_reports TO 'agentgate_app'@'%';
-- No DELETE on audit_log (insert-only)

-- 4.2 Audit User (Insert-Only)
-- Dedicated user with ONLY INSERT privileges for tamper-evident audit logs.
CREATE USER IF NOT EXISTS 'agentgate_audit'@'%' IDENTIFIED BY '<choose_strong_password>';
GRANT INSERT ON audit_log TO 'agentgate_audit'@'%';
GRANT INSERT ON lea_audit_log TO 'agentgate_audit'@'%';

-- 4.3 Read-Only User (For Analytics)
-- Used for reporting and dashboard queries.
-- Cannot modify any data.
CREATE USER IF NOT EXISTS 'agentgate_readonly'@'%' IDENTIFIED BY '<choose_strong_password>';
GRANT SELECT ON users TO 'agentgate_readonly'@'%';
GRANT SELECT ON audit_log TO 'agentgate_readonly'@'%';
GRANT SELECT ON lea_audit_log TO 'agentgate_readonly'@'%';
GRANT SELECT ON lea_reports TO 'agentgate_readonly'@'%';

-- ============================================
-- 5. MAINTENANCE & CLEANUP
-- ============================================

-- 5.1 Auto-purge login attempts older than 30 days
CREATE EVENT IF NOT EXISTS purge_login_attempts
ON SCHEDULE EVERY 1 DAY
DO
    DELETE FROM login_attempts
    WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY);

-- 5.2 Auto-purge expired lockouts
CREATE EVENT IF NOT EXISTS purge_lockouts
ON SCHEDULE EVERY 1 HOUR
DO
    DELETE FROM lockouts
    WHERE locked_until < NOW();

-- 5.3 Auto-disable expired LEA accounts
-- Demotes expired LEA observers to read_only instead of deleting.
CREATE EVENT IF NOT EXISTS disable_lea_accounts
ON SCHEDULE EVERY 1 DAY
DO
    UPDATE users
    SET role = 'read_only'
    WHERE role = 'lea_observer'
    AND account_expiry < NOW()
    AND account_expiry IS NOT NULL;

-- ============================================
-- 6. VERIFICATION QUERIES
-- ============================================
-- Run these to verify everything is set up correctly.
-- ============================================

-- Show all tables
SHOW TABLES;

-- Show grants for each user
SHOW GRANTS FOR 'agentgate_app'@'%';
SHOW GRANTS FOR 'agentgate_audit'@'%';
SHOW GRANTS FOR 'agentgate_readonly'@'%';

-- Check if events are enabled
SHOW VARIABLES LIKE 'event_scheduler';

-- ============================================
-- END OF FILE
-- ============================================