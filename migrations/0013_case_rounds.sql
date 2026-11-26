-- One row per review round that reached a verdict (see docs/analyst-guide.md, "판정 투표").
--
-- `cases` only holds the current state: reopening a closed case clears its verdict, so what a
-- round concluded, why it was reopened and whether the re-review changed the verdict could not be
-- told afterwards. This table keeps that history. It is what `GET /stats/labels` measures (reopen
-- rate, verdicts changed on re-review, rounds without a majority) and what a re-review's alert
-- quotes as the previous verdict.
--
-- Reopening now needs a reason (`PATCH /cases/:id` with `reason`); it is stored here.

CREATE TABLE case_rounds (
  case_id       UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  round         INT  NOT NULL CHECK (round >= 1),
  verdict       case_verdict NOT NULL,
  -- NULL for rounds closed before quorum voting existed
  verdict_basis TEXT CHECK (verdict_basis IN ('MAJORITY', 'NO_MAJORITY')),
  closed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- set when an admin reopened the case out of this round
  reopened_at   TIMESTAMPTZ,
  reopened_by   UUID REFERENCES users(id),
  reopen_reason TEXT,
  PRIMARY KEY (case_id, round),
  CHECK ((reopened_at IS NULL) = (reopen_reason IS NULL))
);

-- Cases that are closed right now: their current round is known. Rounds of cases reopened before
-- this migration are not recoverable and stay unrecorded.
INSERT INTO case_rounds (case_id, round, verdict, verdict_basis, closed_at)
SELECT id, review_round, verdict, verdict_basis, COALESCE(closed_at, now())
FROM cases
WHERE status = 'CLOSED' AND verdict IS NOT NULL;
