-- 004: allow persisted external-domain assessments.
-- Existing GitHub, ZIP and historical directory reports remain valid.
ALTER TABLE audits DROP CONSTRAINT IF EXISTS audits_source_kind_check;
ALTER TABLE audits
    ADD CONSTRAINT audits_source_kind_check
    CHECK (source_kind IN ('github', 'zip', 'directory', 'domain', 'github_domain'));
