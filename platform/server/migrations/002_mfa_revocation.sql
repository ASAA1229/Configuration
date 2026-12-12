-- Platform-side TOTP (RFC 6238) factors, recovery codes, session MFA state and package revocation.
CREATE TABLE mfa_factors (
  employee_id TEXT PRIMARY KEY REFERENCES employees(id) ON DELETE CASCADE,
  secret_enc TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','active')),
  last_counter INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL,
  confirmed_at TEXT
);
CREATE TABLE mfa_recovery_codes (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX idx_mfa_recovery_employee ON mfa_recovery_codes(employee_id);
ALTER TABLE sessions ADD COLUMN mfa_verified_at TEXT;
ALTER TABLE packages ADD COLUMN revoked_at TEXT;
ALTER TABLE packages ADD COLUMN revoked_reason TEXT;
