"""教材用の「旧環境に残った監視システム」。架空データだけを扱う。"""
import hashlib
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-lab-d163-legacy-monitor"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def authorized(request: Request) -> bool:
    # 層2：鍵はハッシュで照合し、失効していない・期限内のものだけを通す（漏れた共有鍵は失効済み）
    token = bearer(request)
    if not token or len(token) > 200:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute(
            "SELECT 1 FROM lab_monitor_keys WHERE key_sha256 = %s AND revoked_at IS NULL AND expires_at > now()",
            (digest,),
        ).fetchone()
    return row is not None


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
            "SELECT users_total, merchants_total, charges_total, errors_24h FROM lab_monitor_metrics"
        ).fetchone()
    return row


# 層3：利用者・加盟店の個人情報を返す画面は監視に要らないため置かない


@app.get("/api/error-logs")
def error_logs(request: Request):
    if not authorized(request):
        return deny()
    with db() as conn:
        rows = conn.execute(
            "SELECT log_id, source, error_code, card_last4, created_at FROM lab_error_logs"
            " ORDER BY log_id DESC LIMIT 50"
        ).fetchall()
    return {"items": rows}
