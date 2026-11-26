-- Visibility for registry lookups (see src/domaincheck.rs).
--
-- A failed refresh keeps the previous known answer and used to write nothing, so an outage (for
-- example outbound https blocked after a firewall change) left no trace: the stored answers just
-- aged. The last failure is now recorded separately from the answer itself, and `/stats/queue`
-- reports it.
ALTER TABLE domain_checks ADD COLUMN last_failure    TEXT;
ALTER TABLE domain_checks ADD COLUMN last_failure_at TIMESTAMPTZ;
CREATE INDEX idx_domain_checks_undecided ON domain_checks(checked_at) WHERE status = 'UNKNOWN';
