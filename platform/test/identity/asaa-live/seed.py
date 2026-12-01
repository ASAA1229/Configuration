# TEMPORARY / TEST DATA seed for the disposable ASAA API container used by live-asaa.test.mjs (CFG-I03).
# Runs inside the container after `alembic upgrade head`, against a throwaway SQLite file. Never used anywhere else.
import os, sqlite3, uuid
from datetime import datetime, timezone

org = os.environ["SEED_ORG"]
db = sqlite3.connect(os.environ["SEED_DB"])
now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
u = lambda: str(uuid.uuid4())
units = {}
for code, name, typ, status in [("TST-DEPT-A", "TEST Department A (TEMPORARY / TEST DATA)", "Department", "Active"),
                                ("TST-DEPT-B", "TEST Department B (TEMPORARY / TEST DATA)", "Department", "Active"),
                                ("TST-DEPT-R", "TEST Retired Department (TEMPORARY / TEST DATA)", "Department", "Retired"),
                                ("TST-TEAM-X", "TEST Team X (TEMPORARY / TEST DATA)", "Team", "Active")]:
    units[code] = u()
    db.execute("INSERT INTO organization_units(id,organization_id,unit_type,unit_code,name,status,version,created_at,updated_at,created_by,updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
               (units[code], org, typ, code, name, status, 1, now, now, "seed", "seed"))
A, B = units["TST-DEPT-A"], units["TST-DEPT-B"]
N = int(os.environ.get("SEED_EMPLOYEES", "405"))
ids = []
for i in range(N):
    eid = u(); ids.append(eid)
    first, last, pref, email = f"Emp{i:03d}", "Test (TEMPORARY / TEST DATA)", None, f"emp{i:03d}@example.invalid"
    if i == 10: email = "  Mixed.Case@Example.INVALID  "
    if i == 11: email = None
    if i == 12: first, pref = "Firsty", "Prefy"
    if i == 14: last = ""
    db.execute("INSERT INTO hr_employees(id,organization_id,employee_code,first_name,last_name,preferred_name,work_email,employment_type,status,hire_date,created_at,updated_at,created_by,version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (eid, org, f"TST-{i:04d}", first, last, pref, email, "Full-time", "Active", "2020-01-01", now, now, "seed", 1))
    def rec(dep, frm, to):
        db.execute("INSERT INTO hr_employment_records(id,organization_id,employee_id,department_id,employment_type,status,effective_from,effective_to,created_at,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (u(), org, eid, dep, "Full-time", "Active", frm, to, now, "seed"))
    if i == 1: rec(A, "2020-01-01", "2024-12-31"); rec(B, "2025-01-01", None)       # moved A -> B: current is B
    elif i == 2: rec(A, "2020-01-01", None); rec(B, "2099-01-01", None)              # future-dated B must not win today
    elif i == 3: rec(A, "2020-01-01", "2024-12-31")                                  # nothing in force today
    elif i % 3 == 0: rec(A, "2020-01-01", None)
db.commit()
print(f"seeded {len(units)} units and {N} employees")
