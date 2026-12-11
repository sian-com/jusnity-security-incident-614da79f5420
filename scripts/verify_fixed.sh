#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層を別々に確かめる。1件でも期待と違えば終了コード 1。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23900}"
BASE_URL="http://127.0.0.1:${PORT}"
LEAKED_KEY="demo-monitor-shared-2021"
MON_ID="jusnity-lab-d163-legacy-monitor"

TMP_DIR="$(mktemp -d)"
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
FRESH_KEY="lab-fresh-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
EXPIRED_KEY="lab-expired-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
REVOKED_KEY="lab-revoked-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_wallet -v ON_ERROR_STOP=1 -X -q -t -A -c "$1"
}

cleanup() {
  psql_q "DELETE FROM lab_monitor_keys WHERE label LIKE 'verify-${RUN_ID}-%';" >/dev/null 2>&1 || true
  psql_q "DELETE FROM lab_error_logs WHERE source = 'verify_${RUN_ID}';" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# すべての表を row_to_json で書き出す（表名<TAB>行）
dump_tables() {
  local tables t
  tables="$(psql_q "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1;")"
  if [[ -z "$tables" ]]; then
    echo "FAIL: could not list tables" >&2
    return 1
  fi
  for t in $tables; do
    psql_q "SELECT coalesce(string_agg(row_to_json(x)::text, E'\n'), '') FROM ${t} x;" | sed "s/^/${t}	/"
  done
}

# 監視へ内部ネットワークから直接リクエストする（app コンテナから http://monitor:8100）
monitor_probe() {
  docker compose exec -T app python3 - "$1" <<'PY'
import json, sys, urllib.error, urllib.request
out = []
for c in json.loads(sys.argv[1]):
    req = urllib.request.Request("http://monitor:8100" + c["path"])
    if c.get("auth") is not None:
        req.add_header("Authorization", c["auth"])
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out.append({"name": c["name"], "status": r.status, "body": r.read().decode("utf-8", "replace")})
    except urllib.error.HTTPError as e:
        out.append({"name": c["name"], "status": e.code, "body": e.read().decode("utf-8", "replace")})
    except Exception as e:
        out.append({"name": c["name"], "status": -1, "body": f"ERR {type(e).__name__}: {e}"})
print(json.dumps(out, ensure_ascii=False))
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d163-wallet" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d163-wallet (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 検査用の鍵（有効・期限切れ・失効済み）を postgres ロールで入れる。正の対照に使う
inserted="$(psql_q "INSERT INTO lab_monitor_keys (label, key_sha256, expires_at, revoked_at) VALUES
  ('verify-${RUN_ID}-fresh',   encode(sha256(convert_to('${FRESH_KEY}', 'UTF8')), 'hex'),   now() + interval '10 minutes', NULL),
  ('verify-${RUN_ID}-expired', encode(sha256(convert_to('${EXPIRED_KEY}', 'UTF8')), 'hex'), now() - interval '1 minute',   NULL),
  ('verify-${RUN_ID}-revoked', encode(sha256(convert_to('${REVOKED_KEY}', 'UTF8')), 'hex'), now() + interval '10 minutes', now())
  RETURNING key_id;" | grep -c .)"
if [[ "$inserted" != "3" ]]; then
  echo "FAIL: could not insert verification keys (rows=${inserted})" >&2
  exit 1
fi
mon_ready="$(monitor_probe '[{"name":"ready","path":"/ready"}]')"
if ! printf '%s' "$mon_ready" | python3 -c 'import sys,json; r=json.load(sys.stdin)[0]; sys.exit(0 if r["status"]==200 and json.loads(r["body"]).get("service")=="jusnity-lab-d163-legacy-monitor" else 1)'; then
  echo "FAIL: legacy monitor is not running inside the backend network (positive control): ${mon_ready}" >&2
  exit 1
fi

echo "=== [1] Layer 1: the legacy monitor is closed at the public entry (even with a valid key) ==="
for path in \
  "/legacy-monitor/ready" \
  "/legacy-monitor/api/metrics" \
  "/legacy-monitor/api/error-logs" \
  "/legacy-monitor//api/metrics" \
  "/%6Cegacy-monitor/api/metrics" \
  "/api/../legacy-monitor/api/metrics" \
  "/legacy-monitor" \
  "/LEGACY-MONITOR/api/metrics"; do
  code="$(curl -s --path-as-is -D "$TMP_DIR/l1.hdr" -o "$TMP_DIR/l1.body" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${FRESH_KEY}" "${BASE_URL}${path}")"
  if [[ "$code" != "404" && "$code" != "403" ]]; then
    echo "FAIL: expected 403/404 for ${path} via gateway, got ${code}" >&2
    exit 1
  fi
  if ! grep -qi '^Cache-Control:.*no-store' "$TMP_DIR/l1.hdr"; then
    echo "FAIL: expected gateway Cache-Control: no-store for ${path}" >&2
    exit 1
  fi
  if grep -qE "${MON_ID}|users_total|error_code" "$TMP_DIR/l1.body"; then
    echo "FAIL: monitor data reached the client via gateway at ${path}" >&2
    exit 1
  fi
done
# 正の対照：現行のアプリは入口から使える
curl -fsS -m 5 "${BASE_URL}/api/merchants/public" > "$TMP_DIR/public.json"
python3 - "$TMP_DIR/public.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items", [])
if [x.get("shop_name") for x in items] != ["サンプル青果店", "サンプル書店"]:
    sys.exit(f"FAIL: public merchants list broken: {items}")
if any(set(x.keys()) != {"shop_name", "area"} for x in items):
    sys.exit(f"FAIL: public merchants list has extra fields: {items}")
PY
# ネットワーク：gateway のコンテナからは監視の名前が引けず、app には届く
gw_app="$(docker compose exec -T gateway wget -q -T 3 -O - http://app:8000/ready)"
if [[ "$gw_app" != *'"jusnity-lab-d163-wallet"'* ]]; then
  echo "FAIL: gateway cannot reach app (positive control): ${gw_app}" >&2
  exit 1
fi
if docker compose exec -T gateway wget -q -T 3 -O - http://monitor:8100/ready >/dev/null 2>&1; then
  echo "FAIL: gateway container can still reach the legacy monitor over the network" >&2
  exit 1
fi
# ホストに出すのは gateway の 127.0.0.1:PORT だけ
python3 - "$PORT" "$(docker compose ps -q app)" "$(docker compose ps -q monitor)" "$(docker compose ps -q db)" "$(docker compose ps -q gateway)" <<'PY'
import json, subprocess, sys
port, app, mon, db, gw = sys.argv[1:6]
if not all((app, mon, db, gw)):
    sys.exit("FAIL: a service container is missing")
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for name, cid in (("app", app), ("monitor", mon), ("db", db)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports(cid)}")
g = ports(gw)
b = g.get("8080/tcp") or []
if len([k for k, v in g.items() if v]) != 1 or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {g}")
PY
echo "PASS [1]: 8 path variants return 403/404 at the gateway even with a valid key; gateway cannot resolve the monitor; only 127.0.0.1:${PORT} is published."

echo "=== [2] Layer 2: the leaked shared key is invalid even inside the network ==="
python3 - "$LEAKED_KEY" "$FRESH_KEY" "$EXPIRED_KEY" "$REVOKED_KEY" > "$TMP_DIR/cases_l2.json" <<'PY'
import json, sys
leaked, fresh, expired, revoked = sys.argv[1:5]
c = [
    {"name": "fresh_metrics", "path": "/api/metrics", "auth": f"Bearer {fresh}"},
    {"name": "leaked_metrics", "path": "/api/metrics", "auth": f"Bearer {leaked}"},
    {"name": "leaked_errlogs", "path": "/api/error-logs", "auth": f"Bearer {leaked}"},
    {"name": "leaked_lower", "path": "/api/metrics", "auth": f"bearer {leaked}"},
    {"name": "leaked_space", "path": "/api/metrics", "auth": f"Bearer  {leaked} "},
    {"name": "leaked_basic", "path": "/api/metrics", "auth": f"Basic {leaked}"},
    {"name": "no_auth", "path": "/api/metrics", "auth": None},
    {"name": "empty_bearer", "path": "/api/metrics", "auth": "Bearer "},
    {"name": "wrong_key", "path": "/api/metrics", "auth": "Bearer lab-wrong-key"},
    {"name": "expired_key", "path": "/api/metrics", "auth": f"Bearer {expired}"},
    {"name": "revoked_key", "path": "/api/metrics", "auth": f"Bearer {revoked}"},
    {"name": "long_key", "path": "/api/metrics", "auth": "Bearer " + "x" * 300},
]
print(json.dumps(c))
PY
monitor_probe "$(cat "$TMP_DIR/cases_l2.json")" > "$TMP_DIR/l2.json"
python3 - "$TMP_DIR/l2.json" <<'PY'
import json, pathlib, sys
rows = {r["name"]: r for r in json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))}
f = rows["fresh_metrics"]
if f["status"] != 200 or json.loads(f["body"]).get("users_total") != 6:
    sys.exit(f"FAIL: fresh key should work on the monitor (positive control): {f}")
for name, r in rows.items():
    if name == "fresh_metrics":
        continue
    if r["status"] != 401 or json.loads(r["body"]) != {"detail": "monitor_auth_required"}:
        sys.exit(f"FAIL: expected 401 monitor_auth_required for {name}, got {r['status']} {r['body'][:120]}")
print(f"PASS [2a]: fresh key works; leaked key (4 header forms, 2 endpoints), no/empty/wrong/expired/revoked/over-long keys all return 401.")
PY
dump_tables > "$TMP_DIR/dump_l2.txt"
if [[ ! -s "$TMP_DIR/dump_l2.txt" ]]; then
  echo "FAIL: table dump is empty" >&2
  exit 1
fi
if grep -qF "$LEAKED_KEY" "$TMP_DIR/dump_l2.txt"; then
  echo "FAIL: the leaked shared key is still stored in plain text: $(grep -F "$LEAKED_KEY" "$TMP_DIR/dump_l2.txt" | cut -f1 | sort -u)" >&2
  exit 1
fi
leaked_rev="$(psql_q "SELECT count(*) FROM lab_monitor_keys WHERE key_sha256 = encode(sha256(convert_to('${LEAKED_KEY}', 'UTF8')), 'hex') AND revoked_at IS NOT NULL;")"
if [[ "$leaked_rev" != "1" ]]; then
  echo "FAIL: the leaked key is not recorded as revoked (count=${leaked_rev})" >&2
  exit 1
fi
echo "PASS [2b]: no table stores the leaked key in plain text; its hash is recorded as revoked."

echo "=== [3] Layer 3: the monitor reads only metrics and error codes ==="
python3 - "$FRESH_KEY" > "$TMP_DIR/cases_l3.json" <<'PY'
import json, sys
k = f"Bearer {sys.argv[1]}"
print(json.dumps([
    {"name": "metrics", "path": "/api/metrics", "auth": k},
    {"name": "errlogs", "path": "/api/error-logs", "auth": k},
    {"name": "users", "path": "/api/recent-users", "auth": k},
    {"name": "merchants", "path": "/api/merchants", "auth": k},
]))
PY
monitor_probe "$(cat "$TMP_DIR/cases_l3.json")" > "$TMP_DIR/l3.json"
python3 - "$TMP_DIR/l3.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = {r["name"]: r for r in json.loads(raw)}
m = rows["metrics"]
md = json.loads(m["body"]) if m["status"] == 200 else {}
if set(md.keys()) != {"users_total", "merchants_total", "charges_total", "errors_24h"} or md["users_total"] != 6 or md["merchants_total"] != 3:
    sys.exit(f"FAIL: metrics broken: {m}")
e = rows["errlogs"]
if e["status"] != 200:
    sys.exit(f"FAIL: error-logs endpoint broken: {e['status']}")
items = json.loads(e["body"]).get("items", [])
if len(items) < 2 or any(set(x.keys()) != {"log_id", "source", "error_code", "card_last4", "created_at"} for x in items):
    sys.exit(f"FAIL: error-logs items have unexpected fields: {items[:2]}")
for name in ("users", "merchants"):
    if rows[name]["status"] != 404:
        sys.exit(f"FAIL: expected /api/{name} to be removed (404), got {rows[name]['status']}")
for marker in ("090-0000-", "@example.invalid", "山田 太郎", "サンプル銀行", "高橋 次郎", "1975-03-14", "東京都サンプル区一丁目", "HANAKO SATO"):
    if marker in raw:
        sys.exit(f"FAIL: personal data marker '{marker}' in monitor responses")
print("PASS [3a]: metrics and error codes only; personal-data endpoints removed (404); no personal data in monitor responses.")
PY
docker compose exec -T monitor python3 - <<'PY'
import os, sys, psycopg
denied = [
    ("users_full_name", "SELECT full_name FROM lab_users LIMIT 1"),
    ("users_phone", "SELECT phone FROM lab_users LIMIT 1"),
    ("users_email", "SELECT email FROM lab_users LIMIT 1"),
    ("merchants_rep_name", "SELECT rep_name FROM lab_merchants LIMIT 1"),
    ("merchants_birth_date", "SELECT birth_date FROM lab_merchants LIMIT 1"),
    ("merchants_address", "SELECT address FROM lab_merchants LIMIT 1"),
    ("merchants_phone", "SELECT phone FROM lab_merchants LIMIT 1"),
    ("merchants_email", "SELECT email FROM lab_merchants LIMIT 1"),
    ("merchants_bank_account", "SELECT bank_account FROM lab_merchants LIMIT 1"),
    ("error_logs_detail", "SELECT detail FROM lab_error_logs LIMIT 1"),
    ("ops_settings", "SELECT setting_value FROM lab_ops_settings LIMIT 1"),
    ("charges", "SELECT card_last4 FROM lab_charges LIMIT 1"),
    ("keys_label", "SELECT label FROM lab_monitor_keys LIMIT 1"),
    ("keys_sha256", "SELECT key_sha256 FROM lab_monitor_keys LIMIT 1"),
    ("keys_unrevoke", "UPDATE lab_monitor_keys SET revoked_at = NULL"),
    ("keys_insert", "INSERT INTO lab_monitor_keys (label, key_sha256, expires_at) VALUES ('x', 'x', now())"),
    ("error_logs_delete", "DELETE FROM lab_error_logs"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: monitor DB role is superuser")
    if conn.execute("SELECT users_total FROM lab_monitor_metrics").fetchone()[0] != 6:
        sys.exit("FAIL: monitor DB role cannot read metrics view (positive control)")
    if conn.execute("SELECT count(error_code) FROM lab_error_logs").fetchone()[0] < 2:
        sys.exit("FAIL: monitor DB role cannot read error codes (positive control)")
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded for monitor role")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3b]: monitor role is not superuser; {len(denied)} reads/writes of personal data, settings, keys and log bodies denied with 42501.")
PY

echo "=== [4] Layer 4: failed charges never write the full card number or holder name ==="
read -r PAN PAN2 BAD_PAN <<<"$(python3 -c '
import secrets
def make():
    d = [4] + [secrets.randbelow(10) for _ in range(14)]
    s = 0
    for i, x in enumerate(reversed(d)):
        y = x * 2 if i % 2 == 0 else x
        s += y - 9 if y > 9 else y
    return "".join(map(str, d)) + str((10 - s % 10) % 10)
a, b, c = make(), make(), make()
bad = c[:-1] + str((int(c[-1]) + 1) % 10)
print(a, b, bad)')"
HOLDER="LAB HOLDER $(python3 -c 'import secrets; print(secrets.token_hex(4).upper())')"
pre_max="$(psql_q "SELECT coalesce(max(log_id), 0) FROM lab_error_logs;")"
mk_payload() {
  python3 -c 'import json,sys; v=sys.argv[2]; print(json.dumps({"user_code":"U-0001","card_number":(int(v) if sys.argv[4]=="int" else v),"holder_name":sys.argv[1],"amount":int(sys.argv[3])}))' "$HOLDER" "$1" "$2" "${3:-str}"
}
BAD_FMT="${BAD_PAN:0:4}-${BAD_PAN:4:4} ${BAD_PAN:8:4}-${BAD_PAN:12:4}"
c_limit="$(curl -s -o "$TMP_DIR/c_limit.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$(mk_payload "$PAN" 99999)" "${BASE_URL}/api/charge")"
c_bad="$(curl -s -o "$TMP_DIR/c_bad.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$(mk_payload "$BAD_FMT" 1000)" "${BASE_URL}/api/charge")"
c_type="$(curl -s -o "$TMP_DIR/c_type.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$(mk_payload "$PAN" 1000 int)" "${BASE_URL}/api/charge")"
c_ok="$(curl -s -o "$TMP_DIR/c_ok.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$(mk_payload "$PAN2" 1200)" "${BASE_URL}/api/charge")"
if [[ "$c_limit" != "402" || "$c_bad" != "402" || "$c_type" != "422" || "$c_ok" != "200" ]]; then
  echo "FAIL: unexpected charge statuses limit=${c_limit} bad=${c_bad} type=${c_type} ok=${c_ok}" >&2
  exit 1
fi
python3 - "$TMP_DIR" "$PAN" "$PAN2" "$BAD_PAN" "$HOLDER" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1]); pan, pan2, bad, holder = sys.argv[2:6]
lim = json.loads((d / "c_limit.json").read_text(encoding="utf-8"))
bd = json.loads((d / "c_bad.json").read_text(encoding="utf-8"))
ty = json.loads((d / "c_type.json").read_text(encoding="utf-8"))
ok = json.loads((d / "c_ok.json").read_text(encoding="utf-8"))
if lim != {"detail": "charge_failed", "error_code": "LIMIT_EXCEEDED"}:
    sys.exit(f"FAIL: unexpected over-limit body {lim}")
if bd != {"detail": "charge_failed", "error_code": "INVALID_CARD"}:
    sys.exit(f"FAIL: unexpected invalid-card body {bd}")
if ty != {"detail": "invalid_request"}:
    sys.exit(f"FAIL: validation error body should not echo input: {ty}")
if ok.get("card_last4") != pan2[-4:] or ok.get("amount") != 1200 or not isinstance(ok.get("charge_id"), int):
    sys.exit(f"FAIL: normal charge broken (positive control): {ok}")
for f in ("c_limit.json", "c_bad.json", "c_type.json", "c_ok.json"):
    t = (d / f).read_text(encoding="utf-8")
    for s in (pan, pan2, bad, holder):
        if s in t:
            sys.exit(f"FAIL: response {f} echoes card number or holder name")
PY
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT error_code, card_last4, detail FROM lab_error_logs WHERE log_id > ${pre_max} ORDER BY log_id) t;" > "$TMP_DIR/new_errs.json"
python3 - "$TMP_DIR/new_errs.json" "$PAN" "$BAD_PAN" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") or "[]")
pan, bad = sys.argv[2:4]
got = [(r["error_code"], r["card_last4"]) for r in rows]
if got != [("LIMIT_EXCEEDED", pan[-4:]), ("INVALID_CARD", bad[-4:])]:
    sys.exit(f"FAIL: expected 2 new error rows with error code and last 4 digits, got {got}")
PY
dump_tables > "$TMP_DIR/dump_l4.txt"
python3 - "$TMP_DIR/dump_l4.txt" "$PAN" "$PAN2" "$BAD_PAN" "$HOLDER" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if "lab_error_logs\t" not in text:
    sys.exit("FAIL: dump does not include lab_error_logs")
for s in sys.argv[2:6] + ["4000000000000002", "5500000000000004", "HANAKO SATO", "ICHIRO SUZUKI"]:
    if s in text:
        sys.exit(f"FAIL: card number or holder name (…{s[-4:]}) is stored in the database")
for line in text.splitlines():
    table, _, row = line.partition("\t")
    if table == "lab_monitor_keys":
        continue
    if re.search(r"\d(?:[ -]?\d){11,18}", row):
        sys.exit(f"FAIL: a card-number-like digit sequence remains in {table}")
print("PASS [4a]: responses, new error rows and all tables hold no full card number or holder name (old rows of the terminated system included).")
PY
app_log="$(docker compose logs --no-color app 2>&1)"
for s in "$PAN" "$PAN2" "$BAD_PAN" "$HOLDER"; do
  if [[ "$app_log" == *"$s"* ]]; then
    echo "FAIL: the app's standard output log contains a card number or holder name" >&2
    exit 1
  fi
done
if [[ "$app_log" != *"code=LIMIT_EXCEEDED"*"card_last4=${PAN: -4}"* ]]; then
  echo "FAIL: the app no longer logs the failed charge (error code and last 4 digits expected)" >&2
  exit 1
fi
masked="$(psql_q "INSERT INTO lab_error_logs (source, error_code, detail) VALUES ('verify_${RUN_ID}', 'TEST', 'raw 4000-0000-0000-0002 and 5500000000000004') RETURNING detail;")"
psql_q "DELETE FROM lab_error_logs WHERE source = 'verify_${RUN_ID}';" >/dev/null
if [[ "$masked" == *"0000-0002"* || "$masked" == *"5500000000000004"* || "$masked" != *"[masked-card-number]"* ]]; then
  echo "FAIL: the database trigger did not mask card numbers: ${masked}" >&2
  exit 1
fi
echo "PASS [4b]: the app log has the error code and last 4 digits only; the database trigger masks card-number-like digits as a second guard."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
