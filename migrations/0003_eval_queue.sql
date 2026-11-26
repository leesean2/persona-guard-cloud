-- Asynchronous evaluation queue.

-- Evaluation now runs after the request, from stored data only. Two inputs used to live only in
-- the request body, so keep them: the explicit urls, and which snapshot the report was filed with.
-- (Before this, `reassess` silently dropped explicit urls.)
ALTER TABLE reports ADD COLUMN urls TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE reports ADD COLUMN snapshot_id UUID REFERENCES account_snapshots(id) ON DELETE SET NULL;

CREATE TABLE evaluation_jobs (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id     UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  status        TEXT NOT NULL DEFAULT 'PENDING'
                CHECK (status IN ('PENDING','RUNNING','DONE','FAILED')),
  attempts      INT  NOT NULL DEFAULT 0,
  max_attempts  INT  NOT NULL DEFAULT 5,
  run_after     TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at     TIMESTAMPTZ,            -- also the fencing token for the current attempt
  last_error    TEXT,
  assessment_id UUID REFERENCES assessments(id) ON DELETE SET NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at   TIMESTAMPTZ
);
-- Claiming scans only unfinished jobs.
CREATE INDEX idx_jobs_claim ON evaluation_jobs(run_after, created_at)
  WHERE status IN ('PENDING','RUNNING');
CREATE INDEX idx_jobs_report ON evaluation_jobs(report_id, created_at DESC);
CREATE INDEX idx_jobs_status ON evaluation_jobs(status, created_at DESC);
