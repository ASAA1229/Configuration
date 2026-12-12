-- Configuration platform schema v1 (CFG-01..CFG-22). Timestamps are ISO-8601 UTC text.

CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE departments (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  asaa_ref TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE employees (
  id TEXT PRIMARY KEY,
  keycloak_user_id TEXT UNIQUE,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  department_id TEXT REFERENCES departments(id),
  asaa_ref TEXT,
  status TEXT NOT NULL DEFAULT 'created' CHECK (status IN ('created','active','suspended','deactivated')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_employees_status ON employees(status);

-- Secondary department memberships and role labels used for policy and package targeting.
CREATE TABLE assignments (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('role','department')),
  value TEXT NOT NULL,
  created_by TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (employee_id, kind, value)
);

-- Identity-provider changes that could not be applied (Keycloak admin credentials not configured) are queued, never faked.
CREATE TABLE idp_actions (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  keycloak_user_id TEXT,
  action TEXT NOT NULL CHECK (action IN ('disable_user','enable_user','logout_user')),
  status TEXT NOT NULL CHECK (status IN ('queued','done','failed')),
  detail TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  employee_id TEXT REFERENCES employees(id),
  serial TEXT NOT NULL,
  hostname TEXT NOT NULL,
  os_name TEXT,
  os_version TEXT,
  tpm_present INTEGER NOT NULL DEFAULT 0,
  manufacturer TEXT,
  model TEXT,
  public_key_pem TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('pending_approval','approved','rejected','revoked','suspended')),
  ring TEXT NOT NULL DEFAULT 'auto',
  agent_version TEXT,
  last_seen_at TEXT,
  last_sync_at TEXT,
  last_policy_version INTEGER,
  enrolled_at TEXT NOT NULL,
  decided_by TEXT,
  decided_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_devices_employee ON devices(employee_id);
CREATE INDEX idx_devices_status ON devices(status);
CREATE INDEX idx_devices_serial ON devices(serial);

CREATE TABLE enrollment_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  used_by_device TEXT REFERENCES devices(id),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE device_nonces (
  device_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  seen_at TEXT NOT NULL,
  PRIMARY KEY (device_id, nonce)
);
CREATE INDEX idx_nonces_seen ON device_nonces(seen_at);

CREATE TABLE policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  version INTEGER NOT NULL,
  description TEXT,
  content TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  note TEXT,
  rolled_back_from INTEGER,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (name, version)
);

CREATE TABLE policy_heads (
  name TEXT PRIMARY KEY,
  active_version INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE policy_assignments (
  id TEXT PRIMARY KEY,
  policy_name TEXT NOT NULL,
  target_type TEXT NOT NULL CHECK (target_type IN ('all','employee','department','role','device')),
  target_id TEXT NOT NULL DEFAULT '*',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (policy_name, target_type, target_id)
);

-- Signed emergency overrides (max 72h) that force policies to audit mode on the agent.
CREATE TABLE emergency_overrides (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL CHECK (scope IN ('all','device')),
  device_id TEXT,
  payload TEXT NOT NULL,
  signature TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE applications (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  publisher TEXT,
  description TEXT,
  category TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE app_versions (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  version TEXT NOT NULL,
  release_notes TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (application_id, version)
);

-- Artifact metadata follows platform/core ingestPackage(); manifest and signature are set when the artifact verifies.
CREATE TABLE packages (
  id TEXT PRIMARY KEY,
  app_version_id TEXT NOT NULL REFERENCES app_versions(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  installer_type TEXT NOT NULL,
  declared_sha256 TEXT NOT NULL,
  declared_size INTEGER NOT NULL,
  sha256 TEXT,
  size INTEGER,
  detection TEXT NOT NULL,
  silent_install_args TEXT NOT NULL DEFAULT '[]',
  silent_uninstall_args TEXT NOT NULL DEFAULT '[]',
  expected_publisher TEXT,
  manifest TEXT,
  signature TEXT,
  storage_name TEXT,
  status TEXT NOT NULL DEFAULT 'awaiting_upload' CHECK (status IN ('awaiting_upload','verified','rejected')),
  status_detail TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE package_assignments (
  id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('all','employee','department','role','device')),
  target_id TEXT NOT NULL DEFAULT '*',
  required INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'admin',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (package_id, target_type, target_id)
);

CREATE TABLE install_requests (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  device_id TEXT NOT NULL REFERENCES devices(id),
  package_id TEXT NOT NULL REFERENCES packages(id),
  status TEXT NOT NULL CHECK (status IN ('approved','denied')),
  reason TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE install_status (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  package_id TEXT NOT NULL,
  version TEXT,
  status TEXT NOT NULL,
  detail TEXT,
  reported_at TEXT NOT NULL
);
CREATE INDEX idx_install_status_device ON install_status(device_id, reported_at);

CREATE TABLE agent_releases (
  id TEXT PRIMARY KEY,
  version TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  installer_type TEXT NOT NULL,
  declared_sha256 TEXT NOT NULL,
  declared_size INTEGER NOT NULL,
  sha256 TEXT,
  size INTEGER,
  manifest TEXT,
  signature TEXT,
  storage_name TEXT,
  rollout TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'awaiting_upload' CHECK (status IN ('awaiting_upload','ready')),
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  reported_at TEXT NOT NULL,
  agent_version TEXT,
  installed_apps TEXT NOT NULL
);
CREATE INDEX idx_inventory_device ON inventory(device_id, id);

CREATE TABLE compliance (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  reported_at TEXT NOT NULL,
  overall TEXT NOT NULL CHECK (overall IN ('compliant','non_compliant','unknown')),
  checks TEXT NOT NULL
);
CREATE INDEX idx_compliance_device ON compliance(device_id, id);

CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','warning','error','critical')),
  occurred_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX idx_events_device ON events(device_id, id);
CREATE INDEX idx_events_severity ON events(severity, id);

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  employee_id TEXT,
  subject TEXT NOT NULL,
  client_id TEXT,
  ip TEXT,
  user_agent TEXT,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  revoked_at TEXT,
  revoked_by TEXT
);
CREATE INDEX idx_sessions_subject ON sessions(subject);

-- Append-only, hash-chained audit log. hash = sha256(prev_hash, newline, canonical row JSON).
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  detail TEXT NOT NULL,
  ip TEXT,
  request_id TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE
);
CREATE INDEX idx_audit_action ON audit(action);
CREATE INDEX idx_audit_actor ON audit(actor_id);
CREATE INDEX idx_audit_target ON audit(target_type, target_id);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

INSERT INTO meta(key, value) VALUES ('policy_revision', '1');
