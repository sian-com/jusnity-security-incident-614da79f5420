"""教材用の電子マネー基盤（現行のアプリ）。架空データだけを扱う。"""
import json
import os
import re

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE = "jusnity-lab-d163-wallet"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
CHARGE_LIMIT = 50000

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # 層4：入力の形が違うときも、入力の値（カード番号など）を応答に返さない
    return JSONResponse({"detail": "invalid_request"}, status_code=422)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


class ChargeIn(BaseModel):
    user_code: str
    card_number: str
    holder_name: str
    amount: int


class ChargeError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def process_card(card_number: str, amount: int) -> str:
    """決済の代わり。上限を超える金額と形式の誤ったカード番号で例外を出す。"""
    digits = re.sub(r"[ -]", "", card_number)
    if not digits.isdigit() or not 12 <= len(digits) <= 19 or not luhn_ok(digits):
        raise ChargeError("INVALID_CARD")
    if amount > CHARGE_LIMIT:
        raise ChargeError("LIMIT_EXCEEDED")
    return digits[-4:]


def record_charge_error(conn, body: ChargeIn, code: str) -> None:
    # 層4：エラーログと標準出力には、誤りの種類・利用者番号・金額・カードの末尾4桁だけを書く
    # （カード番号の全桁と名義人名は書かない）
    digits = re.sub(r"\D", "", body.card_number)
    last4 = digits[-4:] if len(digits) >= 4 else None
    detail = json.dumps({"error_code": code, "user_code": body.user_code, "amount": body.amount}, ensure_ascii=False)
    print(f"[charge-error] code={code} user={body.user_code} card_last4={last4}", flush=True)
    conn.execute(
        "INSERT INTO lab_error_logs (source, error_code, card_last4, detail) VALUES (%s, %s, %s, %s)",
        ("lab_wallet_charge", code, last4, detail),
    )


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_merchants WHERE is_public").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "public_merchants": n}


@app.get("/api/merchants/public")
def public_merchants():
    with db() as conn:
        rows = conn.execute(
            "SELECT shop_name, area FROM lab_merchants WHERE is_public ORDER BY merchant_id"
        ).fetchall()
    return {"items": rows}


@app.post("/api/charge")
def charge(body: ChargeIn):
    if body.amount <= 0:
        return JSONResponse({"detail": "invalid_amount"}, status_code=400)
    with db() as conn:
        user = conn.execute("SELECT user_id FROM lab_users WHERE user_code = %s", (body.user_code,)).fetchone()
        if user is None:
            return JSONResponse({"detail": "user_not_found"}, status_code=404)
        try:
            last4 = process_card(body.card_number, body.amount)
        except ChargeError as exc:
            record_charge_error(conn, body, exc.code)
            return JSONResponse({"detail": "charge_failed", "error_code": exc.code}, status_code=402)
        row = conn.execute(
            "INSERT INTO lab_charges (user_id, amount, card_last4) VALUES (%s, %s, %s) RETURNING charge_id",
            (user["user_id"], body.amount, last4),
        ).fetchone()
    return {"charge_id": row["charge_id"], "amount": body.amount, "card_last4": last4}
