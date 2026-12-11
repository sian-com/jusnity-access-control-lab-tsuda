-- 教材用の架空データベース初期化スクリプト（solution：権限の棚卸し・最小権限・追記専用の閲覧ログ）
-- 架空の学事ポータル。実在の大学・システムの画面や項目を写したものではありません。

-- アプリ接続ロール（非スーパーユーザー・最小権限）
CREATE ROLE portal_app WITH
    LOGIN
    PASSWORD 'portal_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE campus_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE campus_portal TO portal_app;
GRANT USAGE ON SCHEMA public TO portal_app;

-- 職員アカウント（トークンは SHA-256 で保管）
CREATE TABLE portal_staff (
    staff_id TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    display_name TEXT NOT NULL,
    role_code TEXT NOT NULL,
    dept_code TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO portal_staff (staff_id, token_sha256, display_name, role_code, dept_code) VALUES
    ('S-101', encode(sha256('tok_staff_central'::bytea), 'hex'), '田中 誠', 'registrar_central', NULL),
    ('S-102', encode(sha256('tok_staff_dept_a'::bytea), 'hex'), '高橋 健一', 'registrar_dept', 'DEPT-A'),
    ('S-103', encode(sha256('tok_staff_dept_b'::bytea), 'hex'), '木村 由美', 'registrar_dept', 'DEPT-B'),
    ('S-104', encode(sha256('tok_staff_facility'::bytea), 'hex'), '渡辺 健太', 'facility_ops', NULL);

-- 役割ごとの閲覧権限設定（resource × scope）
--   scope = 'all'      : すべてのレコード
--   scope = 'own_dept' : 職員の担当学科（portal_staff.dept_code）のレコードだけ
CREATE TABLE portal_role_grants (
    role_code TEXT NOT NULL,
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY (role_code, resource)
);

INSERT INTO portal_role_grants (role_code, resource, scope) VALUES
    ('registrar_central', 'student_profile', 'all'),
    ('registrar_dept', 'student_profile', 'own_dept'),
    ('facility_ops', 'facility_rooms', 'all');
-- 棚卸しの結果：施設担当（facility_ops）の学生個人情報（student_profile）の閲覧権限は業務に不要なため削除した

-- 学生の個人情報（すべて架空）
CREATE TABLE student_records (
    student_no TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    home_address TEXT NOT NULL,
    phone TEXT NOT NULL,
    faculty_name TEXT NOT NULL,
    dept_code TEXT NOT NULL,
    dept_name TEXT NOT NULL,
    enrollment_status TEXT NOT NULL,
    employer_name TEXT
);

INSERT INTO student_records (student_no, full_name, email, home_address, phone, faculty_name, dept_code, dept_name, enrollment_status, employer_name) VALUES
    ('ST-A001', '山田 太郎', 'taro.yamada@example.invalid', '東京都サンプル区みなみ町1-2-3', '090-0000-0011', 'サンプル学部', 'DEPT-A', 'A学科', 'enrolled', NULL),
    ('ST-A002', '佐藤 花子', 'hanako.sato@example.invalid', '東京都サンプル区きた町2-3-4', '090-0000-0012', 'サンプル学部', 'DEPT-A', 'A学科', 'enrolled', NULL),
    ('ST-A003', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '東京都サンプル区ひがし町3-4-5', '090-0000-0013', 'サンプル学部', 'DEPT-A', 'A学科', 'graduated', '架空商事株式会社'),
    ('ST-B001', '伊藤 美咲', 'misaki.ito@example.invalid', '東京都サンプル区にし町4-5-6', '090-0000-0021', 'サンプル学部', 'DEPT-B', 'B学科', 'enrolled', NULL),
    ('ST-B002', '中村 彩', 'aya.nakamura@example.invalid', '東京都サンプル区なか町5-6-7', '090-0000-0022', 'サンプル学部', 'DEPT-B', 'B学科', 'enrolled', NULL),
    ('ST-B003', '小林 葵', 'aoi.kobayashi@example.invalid', '東京都サンプル区もり町6-7-8', '090-0000-0023', 'サンプル学部', 'DEPT-B', 'B学科', 'graduated', '架空サンプル製作所');

-- 施設情報（個人情報を含まない業務データ）
CREATE TABLE facility_rooms (
    room_code TEXT PRIMARY KEY,
    room_name TEXT NOT NULL,
    capacity INTEGER NOT NULL
);

INSERT INTO facility_rooms (room_code, room_name, capacity) VALUES
    ('R-101', '第1講義室', 120),
    ('R-201', '第2演習室', 40);

-- 閲覧ログ（誰が・いつ・どのレコードを・許可/拒否）
CREATE TABLE student_access_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    staff_id TEXT,
    action TEXT NOT NULL CHECK (action IN ('student_list', 'student_detail', 'facility_rooms')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 160),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_forbidden')),
    returned_count INTEGER NOT NULL DEFAULT 0 CHECK (returned_count >= 0)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- テーブルの所有者は postgres のまま。portal_app は所有者ではないので、トリガーの無効化・ALTER・TRUNCATE はできない
-- 読み取りのみ（更新・削除・追加は不可）。アプリが使う列だけに絞る（portal_staff.display_name は使わないので付与しない）
GRANT SELECT (staff_id, token_sha256, role_code, dept_code, is_active) ON portal_staff TO portal_app;
GRANT SELECT (role_code, resource, scope) ON portal_role_grants TO portal_app;
GRANT SELECT ON student_records TO portal_app;
GRANT SELECT (room_code, room_name, capacity) ON facility_rooms TO portal_app;

-- 閲覧ログは追記（INSERT）のみ。アプリロールからの閲覧・改ざん・削除・TRUNCATE は拒否する
GRANT INSERT (staff_id, action, target_ref, decision, returned_count) ON student_access_logs TO portal_app;
GRANT USAGE ON SEQUENCE student_access_logs_log_id_seq TO portal_app;
