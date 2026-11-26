-- Provenance of the claimed company domain: looked up by the reporter on the official site
-- (VERIFIED) or as stated by the contact (CONTACT). A contact-stated domain proves nothing on its
-- own; the identity rules show which one they compared against. NULL = not said.
ALTER TABLE account_snapshots ADD COLUMN claimed_company_domain_source TEXT
  CHECK (claimed_company_domain_source IN ('VERIFIED', 'CONTACT'));
