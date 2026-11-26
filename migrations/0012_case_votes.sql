-- Verdicts by quorum (see docs/analyst-guide.md, "판정 투표").
--
-- `POST /cases/:id/verdict` is now a vote. A case closes when one verdict has a majority of
-- `VERDICT_QUORUM` (quorum / 2 + 1), or as UNDETERMINED when the quorum is full without one.
-- With the default quorum of 1 the first vote decides, as before.
--
-- A closed case refuses further votes. An admin reopens it for re-review (`PATCH /cases/:id`),
-- which starts a new round: earlier rounds' votes stay for the audit trail but no longer count.

ALTER TABLE cases
  ADD COLUMN review_round INT NOT NULL DEFAULT 1 CHECK (review_round >= 1),
  -- How the verdict was reached. NULL for cases closed before quorum voting existed.
  --   MAJORITY     one verdict had a majority
  --   NO_MAJORITY  the quorum filled up split three ways; stored as UNDETERMINED, but it means
  --                "the analysts disagreed", not "the analysts agreed it cannot be told"
  ADD COLUMN verdict_basis TEXT CHECK (verdict_basis IN ('MAJORITY', 'NO_MAJORITY'));

CREATE TABLE case_votes (
  case_id         UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  round           INT  NOT NULL,
  analyst_id      UUID NOT NULL REFERENCES users(id),
  verdict         case_verdict NOT NULL,
  note            TEXT,
  -- rule code -> CORRECT|WRONG, as sent with the vote; merged by majority when the case closes
  signal_feedback JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- the assessment the analyst looked at (the latest one when voting)
  assessment_id   UUID REFERENCES assessments(id) ON DELETE SET NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- one vote per analyst per round; voting again replaces it
  PRIMARY KEY (case_id, round, analyst_id)
);
