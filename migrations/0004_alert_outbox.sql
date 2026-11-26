-- Durable webhook alerts (transactional outbox).
--
-- Alerts used to be sent fire-and-forget once; a failing or unreachable webhook, or a restart at
-- the wrong moment, lost them. A row is now written in the same transaction as the assessment
-- that triggered it and delivered by a worker with retries, the same way evaluation jobs run.
-- The payload holds ids, level, score and rule codes only (no handle, summary or message text).
CREATE TABLE alert_deliveries (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id     UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  payload       JSONB NOT NULL,
  status        TEXT NOT NULL DEFAULT 'PENDING'
                CHECK (status IN ('PENDING','RUNNING','DONE','FAILED')),
  attempts      INT  NOT NULL DEFAULT 0,
  max_attempts  INT  NOT NULL DEFAULT 10,
  run_after     TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at     TIMESTAMPTZ,            -- fencing token for the current attempt
  last_error    TEXT,
  last_status   INT,                    -- HTTP status of the last response, if any
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at   TIMESTAMPTZ
);
CREATE INDEX idx_alerts_claim ON alert_deliveries(run_after, created_at)
  WHERE status IN ('PENDING','RUNNING');
CREATE INDEX idx_alerts_status ON alert_deliveries(status, created_at DESC);
CREATE INDEX idx_alerts_report ON alert_deliveries(report_id);
