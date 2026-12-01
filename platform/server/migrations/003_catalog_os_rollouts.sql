-- Application lifecycle, availability rules and soft delete; assignment by operating system; per-package staged rollouts.
ALTER TABLE applications ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'published' CHECK (lifecycle IN ('draft','published','deprecated','retired'));
ALTER TABLE applications ADD COLUMN availability TEXT;
ALTER TABLE applications ADD COLUMN deleted_at TEXT;

-- SQLite cannot alter a CHECK constraint: rebuild the two assignment tables with the extra target type 'os'.
CREATE TABLE package_assignments_new (
  id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('all','employee','department','role','device','os')),
  target_id TEXT NOT NULL DEFAULT '*',
  required INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'admin',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (package_id, target_type, target_id)
);
INSERT INTO package_assignments_new SELECT id, package_id, target_type, target_id, required, source, created_by, created_at FROM package_assignments;
DROP TABLE package_assignments;
ALTER TABLE package_assignments_new RENAME TO package_assignments;

CREATE TABLE policy_assignments_new (
  id TEXT PRIMARY KEY,
  policy_name TEXT NOT NULL,
  target_type TEXT NOT NULL CHECK (target_type IN ('all','employee','department','role','device','os')),
  target_id TEXT NOT NULL DEFAULT '*',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (policy_name, target_type, target_id)
);
INSERT INTO policy_assignments_new SELECT id, policy_name, target_type, target_id, created_by, created_at FROM policy_assignments;
DROP TABLE policy_assignments;
ALTER TABLE policy_assignments_new RENAME TO policy_assignments;

-- One staged rollout per package (core rollout state machine as JSON, same machinery as agent releases).
CREATE TABLE package_rollouts (
  package_id TEXT PRIMARY KEY REFERENCES packages(id) ON DELETE CASCADE,
  rollout TEXT NOT NULL,
  previous_package_id TEXT REFERENCES packages(id),
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
