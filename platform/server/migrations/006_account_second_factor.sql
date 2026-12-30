-- Second factor of administrator and helpdesk accounts that have no employee record (keyed by the token subject),
-- and time-limited break-glass grants made on the server.
CREATE TABLE mfa_account_factors (
  subject TEXT PRIMARY KEY,
  secret_enc TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','active')),
  last_counter INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL,
  confirmed_at TEXT
);
CREATE TABLE mfa_account_recovery_codes (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL REFERENCES mfa_account_factors(subject) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX idx_mfa_account_recovery_subject ON mfa_account_recovery_codes(subject);
CREATE TABLE break_glass_grants (
  subject TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  granted_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_session TEXT
);
