-- 007: durable, actor-scoped asynchronous GitHub remediation jobs.
CREATE TABLE IF NOT EXISTS remediation_jobs (
    id uuid PRIMARY KEY,
    audit_id uuid NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    result jsonb,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    claimed_at timestamptz,
    finished_at timestamptz,
    CHECK ((status = 'completed') = (result IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS remediation_jobs_one_active_per_audit
    ON remediation_jobs (audit_id) WHERE status IN ('queued', 'running');
CREATE INDEX IF NOT EXISTS remediation_jobs_queue_idx
    ON remediation_jobs (created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS remediation_jobs_actor_idx
    ON remediation_jobs (actor_id, created_at DESC);
ALTER TABLE remediation_jobs ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON remediation_jobs FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON remediation_jobs FROM authenticated;
    END IF;
END $$;
