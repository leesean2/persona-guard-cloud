-- Making analyst verdicts usable for rule tuning (see docs/analyst-guide.md).
--
-- 1. Per-signal feedback. A case verdict answers "was the person fake?". A genuine company's
--    risky take-home closes as FALSE_POSITIVE although SEQ_GROOMING_TO_PAYLOAD described the
--    request correctly; counting that against the rule would tune it the wrong way. Analysts can
--    mark each signal of the assessment they judged as CORRECT (its claim is true) or WRONG.
CREATE TABLE signal_feedback (
  case_id       UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  rule_code     TEXT NOT NULL,
  -- the assessment the analyst looked at when judging (the latest one at verdict time)
  assessment_id UUID NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  judgement     TEXT NOT NULL CHECK (judgement IN ('CORRECT', 'WRONG')),
  actor_id      UUID NOT NULL REFERENCES users(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (case_id, rule_code)
);

-- 2. Review sampling. Analysts naturally label the HIGH cases; LOW cases rarely get a verdict,
--    so missed attacks (false negatives) would stay invisible. Cases drawn at random for review
--    are marked, so label statistics can tell sampled labels from self-selected ones.
ALTER TABLE cases ADD COLUMN review_sampled_at TIMESTAMPTZ;
CREATE INDEX idx_cases_review_sampled ON cases(review_sampled_at) WHERE review_sampled_at IS NOT NULL;
