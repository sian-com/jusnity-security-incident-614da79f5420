"""教材用の「旧環境に残った監視システム」。架空データだけを扱う。"""
import hmac
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-lab-d163-legacy-monitor"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
# 運用システムの設定表と同じ値を、期限も失効もない共有の鍵として使っている
SHARED_KEY = os.environ.get("MONITOR_SHARED_KEY", "")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def authorized(request: Request) -> bool:
    token = bearer(request)
    return bool(SHARED_KEY) and hmac.compare_digest(token.encode(), SHARED_KEY.encode())


def deny():
    return JSONResponse({"detail": "monitor_auth_required"}, status_code=401)


@app.get("/ready")
def ready():
    with db() as conn:
        conn.execute("SELECT 1")
    return {"service": SERVICE, "variant": VARIANT}


@app.get("/api/metrics")
def metrics(request: Request):
    if not authorized(request):
        return deny()
    with db() as conn:
        row = conn.execute(
            "SELECT (SELECT count(*) FROM lab_users) AS users_total,"
            " (SELECT count(*) FROM lab_merchants) AS merchants_total,"
            " (SELECT count(*) FROM lab_charges) AS charges_total,"
            " (SELECT count(*) FROM lab_error_logs WHERE created_at > now() - interval '24 hours') AS errors_24h"
        ).fetchone()
    return row


@app.get("/api/recent-users")
def recent_users(request: Request):
    if not authorized(request):
        return deny()
    with db() as conn:
        rows = conn.execute(
            "SELECT user_code, full_name, phone, email, registered_at FROM lab_users"
            " ORDER BY registered_at DESC LIMIT 50"
        ).fetchall()
    return {"items": rows}


@app.get("/api/merchants")
def merchants(request: Request):
    if not authorized(request):
        return deny()
    with db() as conn:
        rows = conn.execute(
            "SELECT shop_name, rep_name, birth_date, address, phone, email, bank_account FROM lab_merchants"
            " ORDER BY merchant_id"
        ).fetchall()
    return {"items": rows}


@app.get("/api/error-logs")
def error_logs(request: Request):
    if not authorized(request):
        return deny()
    with db() as conn:
        rows = conn.execute(
            "SELECT log_id, source, error_code, card_last4, detail, created_at FROM lab_error_logs"
            " ORDER BY log_id DESC LIMIT 50"
        ).fetchall()
    return {"items": rows}
