import hashlib
import os
import re
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-campus-portal-lab"
VARIANT = "hardened-solution"

app = FastAPI(title="Demo Campus Portal", docs_url=None, redoc_url=None, openapi_url=None)

STUDENT_COLUMNS = (
    "student_no, full_name, email, home_address, phone, faculty_name, "
    "dept_code, dept_name, enrollment_status, employer_name"
)
STUDENT_NO_RE = re.compile(r"ST-[A-Z][0-9]{3}")
NO_STORE = {"Cache-Control": "no-store"}


@app.middleware("http")
async def no_store_for_api(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def authenticate_staff(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return conn.execute(
        "SELECT staff_id, role_code, dept_code FROM portal_staff WHERE token_sha256 = %s AND is_active",
        (digest,),
    ).fetchone()


def role_scope(conn, role_code: str, resource: str) -> Optional[str]:
    row = conn.execute(
        "SELECT scope FROM portal_role_grants WHERE role_code = %s AND resource = %s",
        (role_code, resource),
    ).fetchone()
    return row["scope"] if row else None


def student_scope_clause(conn, staff: dict):
    """役割の scope をサーバー側で毎回判定する。未知の scope・担当学科なしは拒否（既定は拒否）。"""
    scope = role_scope(conn, staff["role_code"], "student_profile")
    if scope == "all":
        return "TRUE", ()
    if scope == "own_dept" and staff.get("dept_code"):
        return "dept_code = %s", (staff["dept_code"],)
    return None, None


def audit(conn, staff_id: Optional[str], action: str, target_ref: str, decision: str, returned_count: int) -> None:
    # 個人情報（氏名・住所・電話・メール）やトークンは記録しない。学生番号と判定結果だけを残す。
    # target_ref は切り詰めない（長さ制約に反すれば INSERT が失敗し、応答も返さない＝記録できない閲覧は許さない）
    conn.execute(
        "INSERT INTO student_access_logs (staff_id, action, target_ref, decision, returned_count) "
        "VALUES (%s, %s, %s, %s, %s)",
        (staff_id, action, target_ref, decision, returned_count),
    )


def audit_list(conn, staff_id: str, student_nos: list[str]) -> None:
    # 一覧で返した学生は1人1行で記録する（学生数が増えても学生番号が欠けず、学生番号で絞り込める）
    if not student_nos:
        audit(conn, staff_id, "student_list", "list", "allowed", 0)
        return
    with conn.transaction():
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO student_access_logs (staff_id, action, target_ref, decision, returned_count) "
                "VALUES (%s, 'student_list', %s, 'allowed', 1)",
                [(staff_id, f"student:{no}") for no in student_nos],
            )


def deny(conn, status: int, staff_id: Optional[str], action: str, target_ref: str) -> JSONResponse:
    if status == 401:
        audit(conn, None, action, target_ref, "denied_unauthenticated", 0)
        return JSONResponse(status_code=401, content={"detail": "authentication_required"}, headers=NO_STORE)
    audit(conn, staff_id, action, target_ref, "denied_forbidden", 0)
    return JSONResponse(status_code=403, content={"detail": "forbidden"}, headers=NO_STORE)


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM student_records").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "students_seeded": cnt}


@app.get("/api/students")
def list_students(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if staff is None:
            return deny(conn, 401, None, "student_list", "list")
        clause, params = student_scope_clause(conn, staff)
        if clause is None:
            return deny(conn, 403, staff["staff_id"], "student_list", "list")
        rows = conn.execute(
            f"SELECT {STUDENT_COLUMNS} FROM student_records WHERE {clause} ORDER BY student_no",
            params,
        ).fetchall()
        audit_list(conn, staff["staff_id"], [r["student_no"] for r in rows])
    return {"count": len(rows), "items": rows}


@app.get("/api/students/{student_no}")
def get_student(student_no: str, authorization: Optional[str] = Header(default=None)):
    target = f"student:{student_no}" if STUDENT_NO_RE.fullmatch(student_no) else "student:invalid"
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if staff is None:
            return deny(conn, 401, None, "student_detail", target)
        clause, params = student_scope_clause(conn, staff)
        if clause is None or target == "student:invalid":
            return deny(conn, 403, staff["staff_id"], "student_detail", target)
        row = conn.execute(
            f"SELECT {STUDENT_COLUMNS} FROM student_records WHERE student_no = %s AND ({clause})",
            (student_no, *params),
        ).fetchone()
        if not row:
            # 範囲外と存在しない学生番号を区別しない（同じ 403）
            return deny(conn, 403, staff["staff_id"], "student_detail", target)
        audit(conn, staff["staff_id"], "student_detail", target, "allowed", 1)
    return {"student": row}


@app.get("/api/facilities/rooms")
def list_rooms(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if staff is None:
            return deny(conn, 401, None, "facility_rooms", "rooms")
        if role_scope(conn, staff["role_code"], "facility_rooms") != "all":
            return deny(conn, 403, staff["staff_id"], "facility_rooms", "rooms")
        rows = conn.execute("SELECT room_code, room_name, capacity FROM facility_rooms ORDER BY room_code").fetchall()
        audit(conn, staff["staff_id"], "facility_rooms", "rooms", "allowed", len(rows))
    return {"count": len(rows), "items": rows}
