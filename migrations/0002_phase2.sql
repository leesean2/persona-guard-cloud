-- Phase 2: message ordering + text fingerprints, cluster lookups.

-- Insertion order, so a conversation can be replayed when `sent_at` is missing.
ALTER TABLE report_messages ADD COLUMN seq BIGSERIAL;

-- 64-bit simhash of the normalised body (see src/text.rs). It is derived data: it lets template
-- reuse be detected across reports without keeping anyone's raw text around.
ALTER TABLE report_messages ADD COLUMN simhash BIGINT;

CREATE INDEX idx_msgs_report_seq ON report_messages(report_id, seq);
CREATE INDEX idx_cluster_members_account ON cluster_members(account_id);
