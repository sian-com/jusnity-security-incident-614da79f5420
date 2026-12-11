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

-- 提供を終えた特定事業向けの仕組みのエラーログ（例外時の入力がそのまま残っている）
INSERT INTO lab_error_logs (source, error_code, card_last4, detail, created_at) VALUES
    ('lab_legacy_campaign', 'GATEWAY_TIMEOUT', NULL,
     '{"user_code": "U-0002", "card_number": "4000000000000002", "holder_name": "HANAKO SATO", "amount": 3000}', '2025-03-10 12:00+09'),
    ('lab_legacy_campaign', 'GATEWAY_TIMEOUT', NULL,
     '{"user_code": "U-0003", "card_number": "5500000000000004", "holder_name": "ICHIRO SUZUKI", "amount": 5000}', '2025-04-22 18:30+09');

INSERT INTO lab_ops_settings (setting_name, setting_value) VALUES
    ('legacy_monitor_endpoint', 'http://monitor:8100'),
    ('legacy_monitor_shared_key', 'demo-monitor-shared-2021');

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

-- 旧環境の監視システム：すべての表を読める（個人情報の列・運用設定・エラーログの本文まで）
GRANT SELECT ON ALL TABLES IN SCHEMA public TO lab_monitor;
