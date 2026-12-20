-- Four-eyes policy change control: a requested policy change (create, new version, rollback) waits here until a
-- different administrator approves it. Approval applies the change through the normal versioned path, so history,
-- signing and rollback behave exactly as for a direct change. Rows are never deleted; decisions are audited.
CREATE TABLE policy_change_requests (
  id TEXT PRIMARY KEY,
  policy_name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('create','publish','rollback')),
  content TEXT,
  content_hash TEXT,
  rollback_to INTEGER,
  base_version INTEGER,
  note TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','withdrawn')),
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  decided_by TEXT,
  decided_at TEXT,
  decision_note TEXT,
  result_version INTEGER
);
CREATE INDEX idx_policy_change_requests_status ON policy_change_requests(status, requested_at);
CREATE INDEX idx_policy_change_requests_name ON policy_change_requests(policy_name);
