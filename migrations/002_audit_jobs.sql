-- Audit job lifecycle: queued -> running -> completed | failed.
-- Idempotent: safe to apply more than once.

ALTER TABLE audits ALTER COLUMN report DROP NOT NULL;
ALTER TABLE audits ALTER COLUMN commit_sha DROP NOT NULL;
ALTER TABLE audits ALTER COLUMN schema_version DROP NOT NULL;

ALTER TABLE audits ADD COLUMN IF NOT EXISTS source_ref TEXT;      -- public URL, never a secret
ALTER TABLE audits ADD COLUMN IF NOT EXISTS upload_path TEXT;     -- removed once the job ends
ALTER TABLE audits ADD COLUMN IF NOT EXISTS engines TEXT[];
ALTER TABLE audits ADD COLUMN IF NOT EXISTS error TEXT;           -- sanitised, user-facing
ALTER TABLE audits ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE audits ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
ALTER TABLE audits ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;

ALTER TABLE audits DROP CONSTRAINT IF EXISTS audits_status_check;
ALTER TABLE audits ADD CONSTRAINT audits_status_check
    CHECK (status IN ('queued', 'running', 'completed', 'failed'));

-- A report exists if and only if the audit completed.
ALTER TABLE audits DROP CONSTRAINT IF EXISTS audits_report_state_check;
ALTER TABLE audits ADD CONSTRAINT audits_report_state_check
    CHECK ((status = 'completed') = (report IS NOT NULL));

CREATE INDEX IF NOT EXISTS audits_queue_idx
    ON audits (created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS audits_actor_active_idx
    ON audits (actor_id) WHERE status IN ('queued', 'running');
