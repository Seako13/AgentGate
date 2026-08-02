-- ── Add MFA columns to existing users table ──
-- Note: If a column already exists, this will error.
-- That's fine — it means the migration is already done.

ALTER TABLE users ADD COLUMN totp_secret VARCHAR(255) NULL;
ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN DEFAULT FALSE;
ALTER TABLE users ADD COLUMN backup_codes TEXT NULL;
ALTER TABLE users ADD COLUMN mfa_setup_at TIMESTAMP NULL;
ALTER TABLE users ADD COLUMN account_expiry TIMESTAMP NULL;
ALTER TABLE users ADD COLUMN created_by VARCHAR(50) NULL;
ALTER TABLE users ADD COLUMN break_glass_code VARCHAR(255) NULL;