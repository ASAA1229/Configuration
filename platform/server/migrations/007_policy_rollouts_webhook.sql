-- Staged rollout of a policy version: while a rollout is open the policy's active version stays the previous one, and
-- only the devices the rollout reached get the new version. Finishing makes the new version the active one.
CREATE TABLE policy_rollouts (
  id TEXT PRIMARY KEY,
  policy_name TEXT NOT NULL,
  version INTEGER NOT NULL,
  previous_version INTEGER NOT NULL,
  rollout TEXT NOT NULL,
  open INTEGER NOT NULL DEFAULT 1 CHECK (open IN (0,1)),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_policy_rollouts_open ON policy_rollouts(policy_name) WHERE open = 1;
CREATE TABLE policy_rollout_devices (
  rollout_id TEXT NOT NULL REFERENCES policy_rollouts(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  delivered_at TEXT NOT NULL,
  was_compliant INTEGER NOT NULL,
  outcome TEXT CHECK (outcome IN ('success','failure')),
  detail TEXT,
  PRIMARY KEY (rollout_id, device_id)
);
-- The rollout plan an approval covers (JSON); null means every device at once.
ALTER TABLE policy_change_requests ADD COLUMN rollout TEXT;
-- Outbound webhook: batches waiting to be sent, and the delivery log. The body is removed once it was delivered.
CREATE TABLE webhook_deliveries (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('audit','events','alerts','test')),
  items INTEGER NOT NULL,
  body TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_attempt_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  delivered_at TEXT
);
CREATE INDEX idx_webhook_deliveries_status ON webhook_deliveries(status, next_attempt_at);
-- Devices an alert was sent about, so that the same problem is reported once and its end is reported too.
CREATE TABLE webhook_alerts (
  device_id TEXT PRIMARY KEY,
  reasons TEXT NOT NULL,
  since TEXT NOT NULL
);
