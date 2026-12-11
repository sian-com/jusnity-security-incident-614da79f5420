-- 教材用の架空データだけを入れる。実在の人・会社・カードのデータは入れない。
-- カード番号は決済の試験用として広く知られた番号（実在のカードではない）を使う。

CREATE TABLE lab_users (
    user_id       SERIAL PRIMARY KEY,
    user_code     TEXT UNIQUE NOT NULL,
    full_name     TEXT NOT NULL,
    phone         TEXT NOT NULL,
    email         TEXT NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE lab_merchants (
    merchant_id  SERIAL PRIMARY KEY,
    shop_name    TEXT NOT NULL,
    area         TEXT NOT NULL,
    rep_name     TEXT NOT NULL,
    birth_date   DATE NOT NULL,
    address      TEXT NOT NULL,
    phone        TEXT NOT NULL,
    email        TEXT NOT NULL,
    bank_account TEXT NOT NULL,
    is_public    BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE lab_charges (
    charge_id  SERIAL PRIMARY KEY,
    user_id    INT NOT NULL REFERENCES lab_users(user_id),
    amount     INT NOT NULL,
    card_last4 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_error_logs (
    log_id     BIGSERIAL PRIMARY KEY,
    source     TEXT NOT NULL,
    error_code TEXT NOT NULL,
    card_last4 TEXT,
    detail     TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 運用システムの設定表（教材の前提：ここに置いた値が外へ漏れた）
CREATE TABLE lab_ops_settings (
    setting_name  TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);

INSERT INTO lab_users (user_code, full_name, phone, email, registered_at) VALUES
    ('U-0001', '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid',   '2021-04-01 10:00+09'),
    ('U-0002', '佐藤 花子', '090-0000-0022', 'hanako.sato@example.invalid',   '2021-06-12 11:30+09'),
    ('U-0003', '鈴木 一郎', '090-0000-0033', 'ichiro.suzuki@example.invalid', '2021-08-20 09:15+09'),
    ('U-0004', '伊藤 美咲', '090-0000-0044', 'misaki.ito@example.invalid',    '2022-02-03 14:45+09'),
    ('U-0005', '渡辺 健太', '090-0000-0055', 'kenta.watanabe@example.invalid','2023-05-18 16:20+09'),
    ('U-0006', '中村 彩',   '090-0000-0066', 'aya.nakamura@example.invalid',  '2024-09-09 08:05+09');

INSERT INTO lab_merchants (shop_name, area, rep_name, birth_date, address, phone, email, bank_account, is_public) VALUES
    ('サンプル青果店',   '東京都サンプル区', '高橋 次郎', '1975-03-14', '東京都サンプル区一丁目1-1', '090-0000-0071', 'aokaten@example.invalid',  'サンプル銀行 本店 普通 0000101', TRUE),
    ('サンプル書店',     '東京都サンプル区', '小林 直子', '1982-07-02', '東京都サンプル区二丁目2-2', '090-0000-0072', 'shoten@example.invalid',   'サンプル銀行 本店 普通 0000202', TRUE),
    ('サンプル喫茶(準備中)', '東京都サンプル区', '加藤 三郎', '1990-12-25', '東京都サンプル区三丁目3-3', '090-0000-0073', 'kissa@example.invalid', 'サンプル銀行 本店 普通 0000303', FALSE);

-- 層4：エラーログに桁の並び（カード番号の形）が入ったら伏せる（アプリの書き方に加えた2つ目の守り）
CREATE FUNCTION lab_mask_card_digits() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.detail IS NOT NULL THEN
        NEW.detail := regexp_replace(NEW.detail, '[0-9](?:[ -]?[0-9]){11,18}', '[masked-card-number]', 'g');
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER lab_error_logs_mask_card
    BEFORE INSERT OR UPDATE ON lab_error_logs
    FOR EACH ROW EXECUTE FUNCTION lab_mask_card_digits();

-- 層4：提供を終えた特定事業向けの仕組みのエラーログは、末尾4桁と誤りの種類だけを残した形で入れる
-- （初期化時の1回の処理。定期の削除・保持期間の仕組みではない）
INSERT INTO lab_error_logs (source, error_code, card_last4, detail, created_at) VALUES
    ('lab_legacy_campaign', 'GATEWAY_TIMEOUT', '0002', '{"error_code": "GATEWAY_TIMEOUT", "amount": 3000}', '2025-03-10 12:00+09'),
    ('lab_legacy_campaign', 'GATEWAY_TIMEOUT', '0004', '{"error_code": "GATEWAY_TIMEOUT", "amount": 5000}', '2025-04-22 18:30+09');

-- 層2：運用設定表に鍵の平文を置かない
INSERT INTO lab_ops_settings (setting_name, setting_value) VALUES
    ('legacy_monitor_endpoint', 'internal-only'),
    ('legacy_monitor_key_policy', 'per-key hash with expiry and revocation (lab_monitor_keys)');

-- 層2：監視の鍵はハッシュ・期限・失効日時つきで管理する
CREATE TABLE lab_monitor_keys (
    key_id     SERIAL PRIMARY KEY,
    label      TEXT NOT NULL,
    key_sha256 TEXT UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
-- 漏れた共有鍵は、事前計算したハッシュだけを残して失効させる（平文は init.sql にも表にも残さない）
INSERT INTO lab_monitor_keys (label, key_sha256, created_at, expires_at, revoked_at) VALUES
    ('shared-2021 (leaked)', 'ace238afe9efa5c3c858ddf3e7fb1a152be4dfd51944f17befaab79ac66fa381',
     '2021-04-01 00:00+09', '2099-12-31 00:00+09', now());

-- 層2・層3：監視の鍵の照合は関数経由で行い、lab_monitor に鍵ハッシュ一覧を読ませない
CREATE FUNCTION lab_verify_monitor_key(p_sha256 TEXT) RETURNS BOOLEAN
    LANGUAGE sql
    SECURITY DEFINER
    SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM lab_monitor_keys
        WHERE key_sha256 = p_sha256
          AND revoked_at IS NULL
          AND expires_at > now()
    );
$$;
REVOKE ALL ON FUNCTION lab_verify_monitor_key(TEXT) FROM PUBLIC;

-- 層3：監視に要るのは件数だけ（ビューの持ち主の権限で集計し、監視のロールに元の表を読ませない）
CREATE VIEW lab_monitor_metrics AS
SELECT (SELECT count(*) FROM lab_users) AS users_total,
       (SELECT count(*) FROM lab_merchants) AS merchants_total,
       (SELECT count(*) FROM lab_charges) AS charges_total,
       (SELECT count(*) FROM lab_error_logs WHERE created_at > now() - interval '24 hours') AS errors_24h;

-- ロール
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
CREATE ROLE lab_monitor LOGIN PASSWORD 'lab_monitor_demo_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app, lab_monitor;

-- 現行のアプリ：要る列と操作だけ
GRANT SELECT (user_id, user_code) ON lab_users TO lab_app;
GRANT SELECT (merchant_id, shop_name, area, is_public) ON lab_merchants TO lab_app;
GRANT SELECT (charge_id), INSERT ON lab_charges TO lab_app;
GRANT USAGE ON SEQUENCE lab_charges_charge_id_seq TO lab_app;
GRANT INSERT ON lab_error_logs TO lab_app;
GRANT USAGE ON SEQUENCE lab_error_logs_log_id_seq TO lab_app;

-- 層3：旧環境の監視システムは、集計のビュー・エラーの種類の列・鍵の照合関数だけ
GRANT SELECT ON lab_monitor_metrics TO lab_monitor;
GRANT SELECT (log_id, source, error_code, card_last4, created_at) ON lab_error_logs TO lab_monitor;
GRANT EXECUTE ON FUNCTION lab_verify_monitor_key(TEXT) TO lab_monitor;
