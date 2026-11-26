-- persona-guard schema (PostgreSQL 14+)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ===== users =====
CREATE TYPE user_role AS ENUM ('MEMBER', 'ANALYST', 'ADMIN');

CREATE TABLE users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT UNIQUE NOT NULL,
  display_name  TEXT NOT NULL,
  role          user_role NOT NULL DEFAULT 'MEMBER',
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ===== external accounts =====
CREATE TYPE platform_type AS ENUM
  ('LINKEDIN','GITHUB','TELEGRAM','X','DISCORD','EMAIL','KAKAO','OTHER');

CREATE TABLE external_accounts (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  platform      platform_type NOT NULL,
  handle        TEXT NOT NULL,
  profile_url   TEXT,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (platform, handle)
);

CREATE TABLE account_snapshots (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id         UUID NOT NULL REFERENCES external_accounts(id) ON DELETE CASCADE,
  captured_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  account_created_at TIMESTAMPTZ,
  followers_count    INT,
  following_count    INT,
  post_count         INT,
  bio_text           TEXT,
  claimed_company    TEXT,
  claimed_title      TEXT,
  claimed_location   TEXT,
  profile_image_hash TEXT,
  raw_data           JSONB,
  retention_until    TIMESTAMPTZ
);
CREATE INDEX idx_snap_account ON account_snapshots(account_id, captured_at DESC);
CREATE INDEX idx_snap_imghash ON account_snapshots(profile_image_hash);
CREATE INDEX idx_snap_retention ON account_snapshots(retention_until);

-- ===== reports =====
CREATE TYPE request_type AS ENUM
  ('JOB_OFFER','CODING_TEST','INVESTMENT','COLLAB','FILE_INSTALL',
   'LINK_CLICK','CHANNEL_MOVE','VIDEO_CALL_AVOID','OTHER');

CREATE TABLE reports (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id          UUID NOT NULL REFERENCES users(id),
  account_id           UUID NOT NULL REFERENCES external_accounts(id),
  channel              platform_type NOT NULL,
  first_contact_at     TIMESTAMPTZ,
  summary              TEXT NOT NULL,
  request_types        request_type[] NOT NULL DEFAULT '{}',
  attachments_received BOOLEAN NOT NULL DEFAULT FALSE,
  action_taken         TEXT,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  retention_until      TIMESTAMPTZ
);
CREATE INDEX idx_reports_account ON reports(account_id);
CREATE INDEX idx_reports_reporter ON reports(reporter_id, created_at DESC);

CREATE TABLE report_messages (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id       UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  sent_at         TIMESTAMPTZ,
  direction       TEXT CHECK (direction IN ('INBOUND','OUTBOUND')),
  body            TEXT,
  extracted_urls  TEXT[],
  retention_until TIMESTAMPTZ
);
CREATE INDEX idx_msgs_retention ON report_messages(retention_until);

-- ===== rules / signals / assessments =====
CREATE TYPE rule_category AS ENUM
  ('METADATA','IMAGE','CONTENT','BEHAVIOR','NETWORK','REQUEST','IOC');

CREATE TABLE detection_rules (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code                 TEXT UNIQUE NOT NULL,
  category             rule_category NOT NULL,
  description          TEXT NOT NULL,
  explanation_template TEXT NOT NULL,
  weight               NUMERIC(5,2) NOT NULL,
  is_critical          BOOLEAN NOT NULL DEFAULT FALSE,
  params               JSONB NOT NULL DEFAULT '{}',
  is_active            BOOLEAN NOT NULL DEFAULT TRUE,
  version              INT NOT NULL DEFAULT 1,
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TYPE risk_level AS ENUM ('LOW','MEDIUM','HIGH','CRITICAL');

CREATE TABLE assessments (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id      UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  account_id     UUID NOT NULL REFERENCES external_accounts(id),
  snapshot_id    UUID REFERENCES account_snapshots(id) ON DELETE SET NULL,
  score          NUMERIC(5,2) NOT NULL,
  level          risk_level NOT NULL,
  engine_version TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_assess_report ON assessments(report_id, created_at DESC);
CREATE INDEX idx_assess_level ON assessments(level, created_at DESC);

CREATE TABLE signals (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  assessment_id UUID NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  rule_id       UUID NOT NULL REFERENCES detection_rules(id),
  rule_version  INT NOT NULL,
  contribution  NUMERIC(5,2) NOT NULL,
  explanation   TEXT NOT NULL,
  evidence      JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_signals_assess ON signals(assessment_id);

-- ===== threat intelligence =====
CREATE TYPE ioc_type AS ENUM ('DOMAIN','URL','FILE_HASH','WALLET','EMAIL','HANDLE');

CREATE TABLE ioc_indicators (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  type        ioc_type NOT NULL,
  value       TEXT NOT NULL,
  source      TEXT NOT NULL,
  confidence  SMALLINT CHECK (confidence BETWEEN 0 AND 100),
  added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ,
  UNIQUE (type, value)
);

-- ===== clusters (phase 2) =====
CREATE TABLE clusters (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  label       TEXT,
  reason      TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE cluster_members (
  cluster_id    UUID REFERENCES clusters(id) ON DELETE CASCADE,
  account_id    UUID REFERENCES external_accounts(id) ON DELETE CASCADE,
  link_evidence JSONB NOT NULL DEFAULT '{}',
  PRIMARY KEY (cluster_id, account_id)
);

-- ===== cases / feedback =====
CREATE TYPE case_status AS ENUM ('NEW','IN_REVIEW','CLOSED');
CREATE TYPE case_verdict AS ENUM ('TRUE_POSITIVE','FALSE_POSITIVE','UNDETERMINED');

CREATE TABLE cases (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id    UUID NOT NULL UNIQUE REFERENCES reports(id) ON DELETE CASCADE,
  assigned_to  UUID REFERENCES users(id),
  status       case_status NOT NULL DEFAULT 'NEW',
  verdict      case_verdict,
  verdict_note TEXT,
  opened_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  closed_at    TIMESTAMPTZ
);
CREATE INDEX idx_cases_status ON cases(status, opened_at DESC);

CREATE TABLE case_events (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id    UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  actor_id   UUID NOT NULL REFERENCES users(id),
  event_type TEXT NOT NULL,
  body       TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ===== audit =====
CREATE TABLE audit_logs (
  id          BIGSERIAL PRIMARY KEY,
  actor_id    UUID REFERENCES users(id),
  action      TEXT NOT NULL,
  target_type TEXT,
  target_id   UUID,
  ip_address  INET,
  detail      JSONB,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_actor ON audit_logs(actor_id, created_at DESC);
