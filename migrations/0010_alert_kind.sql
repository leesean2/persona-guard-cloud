-- Alerts now come in two kinds that share the outbox.
--
--   ASSESSMENT  a report reached the alert level (the original alert)
--   VERDICT     an analyst closed the case; sent in the verdict transaction (see `notify`)
--
-- Existing rows are assessment alerts, hence the default. `GET /alerts?kind=VERDICT` filters on it.
ALTER TABLE alert_deliveries
  ADD COLUMN kind TEXT NOT NULL DEFAULT 'ASSESSMENT'
  CHECK (kind IN ('ASSESSMENT', 'VERDICT'));
-- "was this report alerted?" is asked on every verdict
CREATE INDEX idx_alerts_report_kind ON alert_deliveries(report_id, kind);
