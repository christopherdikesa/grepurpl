-- Cerbere audit persistence. Apply with the deployment migration runner.
CREATE TABLE IF NOT EXISTS audits (
    id UUID PRIMARY KEY,
    actor_id TEXT NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    repository TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('github', 'zip', 'directory')),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    status TEXT NOT NULL CHECK (status IN ('completed')),
    report JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audits_actor_created_idx
    ON audits (actor_id, created_at DESC);

CREATE TABLE IF NOT EXISTS findings (
    id BIGSERIAL PRIMARY KEY,
    audit_id UUID NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    fingerprint TEXT,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    payload JSONB NOT NULL,
    UNIQUE (audit_id, finding_id)
);

CREATE INDEX IF NOT EXISTS findings_audit_severity_idx
    ON findings (audit_id, severity);
CREATE INDEX IF NOT EXISTS findings_fingerprint_idx
    ON findings (fingerprint) WHERE fingerprint IS NOT NULL;
