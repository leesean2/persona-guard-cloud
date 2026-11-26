-- Registry facts about the domains a contact uses (sender e-mail domain, claimed company domain),
-- looked up over RDAP before evaluation (src/domaincheck.rs).
--
-- A claimed company domain cannot be taken at face value: an attacker can say "our domain is
-- acme-c0rp.com" and write from it. Whether that domain is registered at all, and since when, is
-- not up to the attacker. Rules read this table, never the network, so re-assessment and rule
-- simulation stay reproducible.
--
-- Rows hold registered domains (`acme.co.kr`) and dates only, no report link and no addresses.
CREATE TABLE domain_checks (
  domain        TEXT PRIMARY KEY,
  status        TEXT NOT NULL CHECK (status IN ('REGISTERED','NOT_FOUND','UNKNOWN')),
  registered_at TIMESTAMPTZ,
  checked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Why the last lookup could not decide (UNKNOWN), e.g. "no RDAP service for .xyz" or "http 503".
  error         TEXT
);
CREATE INDEX idx_domain_checks_checked ON domain_checks(checked_at);
