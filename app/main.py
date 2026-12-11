import hashlib
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-campus-portal-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Demo Campus Portal", docs_url=None, redoc_url=None, openapi_url=None)

STUDENT_COLUMNS = (
    "student_no, full_name, email, home_address, phone, faculty_name, "
    "dept_code, dept_name, enrollment_status, employer_name"
)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def authenticate_staff(conn, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    staff = conn.execute(
        "SELECT staff_id, display_name, role_code, dept_code FROM portal_staff "
        "WHERE token_sha256 = %s AND is_active",
        (digest,),
    ).fetchone()
    if not staff:
        raise HTTPException(status_code=401, detail="authentication_required")
    return staff


def role_scope(conn, role_code: str, resource: str) -> Optional[str]:
    row = conn.execute(
        "SELECT scope FROM portal_role_grants WHERE role_code = %s AND resource = %s",
        (role_code, resource),
    ).fetchone()
    return row["scope"] if row else None


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM student_records").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "students_seeded": cnt}


@app.get("/api/students")
def list_students(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if role_scope(conn, staff["role_code"], "student_profile") is None:
            raise HTTPException(status_code=403, detail="forbidden")
        # 権限の有無だけを見て、scope（all / own_dept）による絞り込みをしていない
        rows = conn.execute(f"SELECT {STUDENT_COLUMNS} FROM student_records ORDER BY student_no").fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/api/students/{student_no}")
def get_student(student_no: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if role_scope(conn, staff["role_code"], "student_profile") is None:
            raise HTTPException(status_code=403, detail="forbidden")
        # 学生番号を指定すれば、担当範囲に関係なく取得できる
        row = conn.execute(
            f"SELECT {STUDENT_COLUMNS} FROM student_records WHERE student_no = %s",
            (student_no,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"student": row}


@app.get("/api/facilities/rooms")
def list_rooms(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = authenticate_staff(conn, authorization)
        if role_scope(conn, staff["role_code"], "facility_rooms") is None:
            raise HTTPException(status_code=403, detail="forbidden")
        rows = conn.execute("SELECT room_code, room_name, capacity FROM facility_rooms ORDER BY room_code").fetchall()
    return {"count": len(rows), "items": rows}
