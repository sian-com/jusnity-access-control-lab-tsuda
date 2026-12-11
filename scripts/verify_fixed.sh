#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20660}"
DIRECT_PORT="${LAB_DIRECT_PORT:-20661}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# req NAME TOKEN PATH -> prints HTTP status; body in $TMP_DIR/NAME.json, headers in $TMP_DIR/NAME.hdr
#   TOKEN: "none" = no Authorization header, "basic" = non-Bearer scheme, otherwise Bearer token
req() {
  local name="$1" tok="$2" path="$3"
  local -a auth=()
  case "$tok" in
    none) ;;
    basic) auth=(-H "Authorization: Basic dXNlcjpwYXNz") ;;
    *) auth=(-H "Authorization: Bearer ${tok}") ;;
  esac
  curl -sS -m 5 -o "$TMP_DIR/${name}.json" -D "$TMP_DIR/${name}.hdr" -w '%{http_code}' ${auth[@]+"${auth[@]}"} "${BASE_URL}${path}"
}

expect_code() {
  local want="$1" got="$2" what="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: expected HTTP ${want} for ${what}, got ${got}" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
# 注意：このスクリプトは solution ブランチの解答例そのものの動作確認用（variant・拒否の本文・権限表・ログの各行まで完全一致で照合する）。
#       自分で直した main に当てても合格しない。
ready_ok=0
variant=""
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if variant="$(echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); ok=d.get("service")=="jusnity-campus-portal-lab" and d.get("students_seeded")==6; print(d.get("variant","")); sys.exit(0 if ok else 1)' 2>/dev/null)"; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-campus-portal-lab did not become ready on ${BASE_URL} (not started yet, or another service on this port?)" >&2
  exit 1
fi
if [[ "$variant" != "hardened-solution" ]]; then
  echo "ERROR: the running lab reports variant='${variant}', not 'hardened-solution'." >&2
  echo "       verify_fixed.sh only checks the solution branch's reference implementation (exact bodies, grant rows and log rows);" >&2
  echo "       it is not a grader for your own fix on main. Run 'docker compose down -v' and start the solution branch to use it." >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d campus_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM student_access_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read student_access_logs max(log_id) (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: role grant inventory (unneeded grant removed, needed grants kept) ==="
expect_code 403 "$(req l1_fac_list tok_staff_facility /api/students)" "facility staff student list"
expect_code 403 "$(req l1_fac_a001 tok_staff_facility /api/students/ST-A001)" "facility staff ST-A001"
expect_code 403 "$(req l1_fac_b002 tok_staff_facility /api/students/ST-B002)" "facility staff ST-B002"
expect_code 200 "$(req l1_fac_rooms tok_staff_facility /api/facilities/rooms)" "facility staff rooms (normal)"
expect_code 200 "$(req l1_central_list tok_staff_central /api/students)" "central registrar student list (normal)"
expect_code 200 "$(req l1_central_b003 tok_staff_central /api/students/ST-B003)" "central registrar ST-B003 (normal)"
expect_code 403 "$(req l1_dept_rooms tok_staff_dept_a /api/facilities/rooms)" "dept registrar rooms (no grant)"

docker compose exec -T db psql -U postgres -d campus_portal -t -A \
  -c "SELECT coalesce(json_agg(g ORDER BY g)::text, '[]') FROM (SELECT role_code || ':' || resource || ':' || scope AS g FROM portal_role_grants) t;" \
  > "$TMP_DIR/grants.json"

python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys

d = pathlib.Path(sys.argv[1])
def body(name):
    return json.loads((d / f"{name}.json").read_text(encoding="utf-8"))

for name in ("l1_fac_list", "l1_fac_a001", "l1_fac_b002", "l1_dept_rooms"):
    if body(name) != {"detail": "forbidden"}:
        sys.exit(f"FAIL: unexpected 403 body for {name}: {body(name)}")

rooms = body("l1_fac_rooms")
if [x.get("room_code") for x in rooms.get("items", [])] != ["R-101", "R-201"]:
    sys.exit(f"FAIL: facility staff rooms list broken: {rooms}")

central = body("l1_central_list")
codes = [x.get("student_no") for x in central.get("items", [])]
if central.get("count") != 6 or codes != ["ST-A001", "ST-A002", "ST-A003", "ST-B001", "ST-B002", "ST-B003"]:
    sys.exit(f"FAIL: central registrar should still list all 6 students, got {codes}")
b003 = body("l1_central_b003").get("student") or {}
if b003.get("full_name") != "小林 葵" or b003.get("employer_name") != "架空サンプル製作所":
    sys.exit(f"FAIL: central registrar ST-B003 detail broken: {b003}")

fac_visible = len(body("l1_fac_list").get("items") or [])
grants = json.loads((d / "grants.json").read_text(encoding="utf-8"))
expected = [
    "facility_ops:facility_rooms:all",
    "registrar_central:student_profile:all",
    "registrar_dept:student_profile:own_dept",
]
if grants != expected:
    sys.exit(f"FAIL: portal_role_grants inventory mismatch: {grants} != {expected}")
print(f"PASS [1]: facility_ops has no student_profile grant (students visible to facility staff: {fac_visible}/{len(codes)}, main shows {len(codes)}/{len(codes)}); "
      f"central/facility normal duties intact; grant inventory = {len(grants)} rows.")
PY

echo "=== [2] Layer 2: server-side scope check (own_dept), enumeration-safe 403, 401 for bad auth ==="
expect_code 200 "$(req l2_a_list tok_staff_dept_a /api/students)" "DEPT-A list"
expect_code 200 "$(req l2_b_list tok_staff_dept_b /api/students)" "DEPT-B list"
expect_code 200 "$(req l2_a_a002 tok_staff_dept_a /api/students/ST-A002)" "DEPT-A own ST-A002"
expect_code 200 "$(req l2_b_b001 tok_staff_dept_b /api/students/ST-B001)" "DEPT-B own ST-B001"

forbidden_specs=(
  "l2_f1|tok_staff_dept_a|/api/students/ST-B001"
  "l2_f2|tok_staff_dept_a|/api/students/ST-B003"
  "l2_f3|tok_staff_dept_b|/api/students/ST-A001"
  "l2_f4|tok_staff_dept_a|/api/students/ST-Z999"
  "l2_f5|tok_staff_dept_a|/api/students/ST-A001%20OR%201%3D1"
)
for spec in "${forbidden_specs[@]}"; do
  IFS='|' read -r name tok path <<<"$spec"
  expect_code 403 "$(req "$name" "$tok" "$path")" "$spec"
done

unauth_specs=(
  "l2_u1|none|/api/students"
  "l2_u2|none|/api/students/ST-A001"
  "l2_u3|invalid_token_xyz|/api/students/ST-A001"
  "l2_u4|basic|/api/students"
  "l2_u5|none|/api/facilities/rooms"
)
for spec in "${unauth_specs[@]}"; do
  IFS='|' read -r name tok path <<<"$spec"
  expect_code 401 "$(req "$name" "$tok" "$path")" "$spec"
done

oa_code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
expect_code 404 "$oa_code" "/openapi.json (schema disabled)"

python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys

d = pathlib.Path(sys.argv[1])
def body(name):
    return json.loads((d / f"{name}.json").read_text(encoding="utf-8"))
def raw(name):
    return (d / f"{name}.json").read_text(encoding="utf-8")

a = body("l2_a_list")
b = body("l2_b_list")
if [x.get("student_no") for x in a.get("items", [])] != ["ST-A001", "ST-A002", "ST-A003"] or a.get("count") != 3:
    sys.exit(f"FAIL: DEPT-A list should be exactly ST-A001..A003, got {a}")
if [x.get("student_no") for x in b.get("items", [])] != ["ST-B001", "ST-B002", "ST-B003"] or b.get("count") != 3:
    sys.exit(f"FAIL: DEPT-B list should be exactly ST-B001..B003, got {b}")
for marker in ("伊藤 美咲", "中村 彩", "小林 葵", "090-0000-002", "DEPT-B"):
    if marker in raw("l2_a_list"):
        sys.exit(f"FAIL: DEPT-B marker '{marker}' leaked into DEPT-A list")

a002 = body("l2_a_a002").get("student") or {}
if a002.get("full_name") != "佐藤 花子" or a002.get("phone") != "090-0000-0012":
    sys.exit(f"FAIL: DEPT-A own detail broken: {a002}")
b001 = body("l2_b_b001").get("student") or {}
if b001.get("full_name") != "伊藤 美咲" or b001.get("dept_code") != "DEPT-B":
    sys.exit(f"FAIL: DEPT-B own detail broken: {b001}")

for name in ("l2_f1", "l2_f2", "l2_f3", "l2_f4", "l2_f5"):
    if body(name) != {"detail": "forbidden"}:
        sys.exit(f"FAIL: unexpected 403 body for {name}: {body(name)} (out-of-scope and missing must be indistinguishable)")
for name in ("l2_u1", "l2_u2", "l2_u3", "l2_u4", "l2_u5"):
    if body(name) != {"detail": "authentication_required"}:
        sys.exit(f"FAIL: unexpected 401 body for {name}: {body(name)}")

for name in ("l2_a_a002", "l2_f1", "l2_u2"):
    hdr = (d / f"{name}.hdr").read_text(encoding="utf-8").lower()
    if "cache-control: no-store" not in hdr:
        sys.exit(f"FAIL: missing Cache-Control: no-store on {name}")
print("PASS [2]: own_dept scope enforced (3/3 per dept), 5 out-of-scope/missing/malformed -> identical 403, 5 bad-auth -> 401, no-store set.")
PY

echo "=== [3] Layer 3: access log rows match every request (list views: one row per returned student), without personal data or tokens ==="
docker compose exec -T db psql -U postgres -d campus_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT staff_id, action, target_ref, decision, returned_count FROM student_access_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_logs.json"

python3 - "$TMP_DIR/new_logs.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
def listed(staff, codes):
    # 一覧で返した学生は1人1行（学生番号を切り捨てずに残す）
    return [(staff, "student_list", f"student:{c}", "allowed", 1) for c in codes]

A3 = ["ST-A001", "ST-A002", "ST-A003"]
B3 = ["ST-B001", "ST-B002", "ST-B003"]
expected = [
    ("S-104", "student_list", "list", "denied_forbidden", 0),
    ("S-104", "student_detail", "student:ST-A001", "denied_forbidden", 0),
    ("S-104", "student_detail", "student:ST-B002", "denied_forbidden", 0),
    ("S-104", "facility_rooms", "rooms", "allowed", 2),
    *listed("S-101", A3 + B3),
    ("S-101", "student_detail", "student:ST-B003", "allowed", 1),
    ("S-102", "facility_rooms", "rooms", "denied_forbidden", 0),
    *listed("S-102", A3),
    *listed("S-103", B3),
    ("S-102", "student_detail", "student:ST-A002", "allowed", 1),
    ("S-103", "student_detail", "student:ST-B001", "allowed", 1),
    ("S-102", "student_detail", "student:ST-B001", "denied_forbidden", 0),
    ("S-102", "student_detail", "student:ST-B003", "denied_forbidden", 0),
    ("S-103", "student_detail", "student:ST-A001", "denied_forbidden", 0),
    ("S-102", "student_detail", "student:ST-Z999", "denied_forbidden", 0),
    ("S-102", "student_detail", "student:invalid", "denied_forbidden", 0),
    (None, "student_list", "list", "denied_unauthenticated", 0),
    (None, "student_detail", "student:ST-A001", "denied_unauthenticated", 0),
    (None, "student_detail", "student:ST-A001", "denied_unauthenticated", 0),
    (None, "student_list", "list", "denied_unauthenticated", 0),
    (None, "facility_rooms", "rooms", "denied_unauthenticated", 0),
]
actual = [(r["staff_id"], r["action"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: access log rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")

for secret in ("山田 太郎", "佐藤 花子", "伊藤 美咲", "小林 葵", "090-0000-00", "@example.invalid",
               "サンプル区", "架空商事", "架空サンプル製作所", "tok_", "invalid_token_xyz", "dXNlcjpwYXNz", "OR 1=1"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into student_access_logs")
print(f"PASS [3]: {len(actual)} log rows match all 21 requests (allowed / forbidden / unauthenticated; list views one row per student) with student numbers only.")
PY

echo "=== [4] Layer 4: host port bindings, internal networks, hardened non-root API, least-privilege non-owner DB role ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: missing container id (api='${api_cid}' db='${db_cid}' gateway='${gw_cid}')" >&2
  exit 1
fi

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}

if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid)
bind = gw.get("8080/tcp") or []
others = {k: v for k, v in gw.items() if k != "8080/tcp" and v}
if others or len(bind) != 1 or bind[0].get("HostIp") != "127.0.0.1" or bind[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

# DB と API は外向き通信のできない内部ネットワークだけにつなぐ（ホスト公開・外向き通信はゲートウェイだけ）
for label, cid in (("db", db_cid), ("api", api_cid)):
    for name in inspect(cid, "{{json .NetworkSettings.Networks}}"):
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip()
        if internal != "true":
            sys.exit(f"FAIL: {label} is attached to non-internal network {name} (outbound traffic possible)")

hc = inspect(api_cid, "{{json .HostConfig}}")
if [c.upper() for c in (hc.get("CapDrop") or [])] not in (["ALL"], ["CAP_ALL"]) or hc.get("CapAdd"):
    sys.exit(f"FAIL: api must drop all capabilities (CapDrop={hc.get('CapDrop')}, CapAdd={hc.get('CapAdd')})")
if hc.get("ReadonlyRootfs") is not True:
    sys.exit("FAIL: api root filesystem is not read-only")
if not any(o.replace("=", ":") in ("no-new-privileges:true", "no-new-privileges") for o in (hc.get("SecurityOpt") or [])):
    sys.exit(f"FAIL: api lacks no-new-privileges (SecurityOpt={hc.get('SecurityOpt')})")
if hc.get("Privileged"):
    sys.exit("FAIL: api runs privileged")
PY

direct_resp="$(curl -sS -m 2 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
if [[ "$direct_resp" == *"jusnity-campus-portal-lab"* ]]; then
  echo "FAIL: direct backend port ${DIRECT_PORT} still serves the lab API" >&2
  exit 1
fi

pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

denied_ops = [
    ("select_logs", "SELECT * FROM student_access_logs LIMIT 1"),
    ("update_logs", "UPDATE student_access_logs SET decision = 'allowed'"),
    ("delete_logs", "DELETE FROM student_access_logs"),
    ("insert_grant", "INSERT INTO portal_role_grants (role_code, resource, scope) VALUES ('facility_ops', 'student_profile', 'all')"),
    ("update_grant", "UPDATE portal_role_grants SET scope = 'all'"),
    ("delete_grant", "DELETE FROM portal_role_grants"),
    ("truncate_logs", "TRUNCATE student_access_logs"),
    ("disable_log_triggers", "ALTER TABLE student_access_logs DISABLE TRIGGER ALL"),
    ("update_staff", "UPDATE portal_staff SET role_code = 'registrar_central'"),
    ("insert_staff", "INSERT INTO portal_staff (staff_id, token_sha256, display_name, role_code) VALUES ('S-999', repeat('0', 64), 'x', 'registrar_central')"),
    ("delete_staff", "DELETE FROM portal_staff"),
    ("select_staff_display_name", "SELECT display_name FROM portal_staff LIMIT 1"),
    ("update_student", "UPDATE student_records SET phone = 'x'"),
    ("delete_student", "DELETE FROM student_records"),
    ("insert_student", "INSERT INTO student_records (student_no, full_name, email, home_address, phone, faculty_name, dept_code, dept_name, enrollment_status) VALUES ('ST-X001','x','x','x','x','x','x','x','x')"),
    ("create_table", "CREATE TABLE lab_probe_tmp (x int)"),
]
allowed_ops = [
    ("select_students", "SELECT student_no FROM student_records LIMIT 1"),
    ("insert_log", "INSERT INTO student_access_logs (staff_id, action, target_ref, decision, returned_count) VALUES ('S-999', 'student_list', 'probe', 'allowed', 0)"),
]

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()
    if row is None or row[0] is not False:
        sys.exit(f"FAIL: app DB role is superuser or unknown ({row})")
    owned = conn.execute(
        "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public' "
        "AND pg_has_role(current_user, tableowner, 'MEMBER')"
    ).fetchall()
    if owned:
        sys.exit(f"FAIL: app DB role owns (or is a member of the owner of) tables: {owned}")
    for label, sql in denied_ops:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
    for label, sql in allowed_ops:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
        except psycopg.Error as exc:
            sys.exit(f"FAIL: required operation {label} failed (sqlstate={exc.sqlstate})")
print(f"PASS [4]: non-superuser, owns no tables; {len(denied_ops)} log-tamper / grant-rewrite / staff-rewrite / data-write ops denied with 42501; read + log-append still work.")
PY
echo "PASS [4]: only 127.0.0.1:${PORT} published, DB and API on internal networks only, direct port ${DIRECT_PORT} closed, API PID 1 uid=${pid1_uid} (cap_drop ALL, read-only rootfs, no-new-privileges)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
