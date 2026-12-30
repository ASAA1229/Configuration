-- Identity-provider changes that were not sent yet when their employee was deleted. idp_actions rows disappear with the
-- employee, which would leave the person's sign-in account active. Only what delivery needs is kept: the account id at
-- the provider and the internal employee id (for the audit trail), no name or email. A row is deleted once it is sent.
CREATE TABLE idp_actions_deleted_employees (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL,
  keycloak_user_id TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('disable_user','enable_user','logout_user')),
  status TEXT NOT NULL CHECK (status IN ('queued','failed')),
  detail TEXT,
  created_at TEXT NOT NULL
);
