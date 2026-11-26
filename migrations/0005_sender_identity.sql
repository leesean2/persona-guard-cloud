-- Sender identity: which domain the contact wrote from, and which domain the company they claim
-- to represent actually uses. A recruiter who claims Acme but writes from a look-alike of
-- acme-corp.com, or from a free mailbox, is one of the strongest signals a report can carry.
--
-- Only domains are stored, never full addresses (the API drops the part before '@'). The columns
-- live on the snapshot, so they are purged with the rest of the profile facts when
-- retention_until passes.
ALTER TABLE account_snapshots ADD COLUMN sender_email_domain    TEXT;
ALTER TABLE account_snapshots ADD COLUMN claimed_company_domain TEXT;
