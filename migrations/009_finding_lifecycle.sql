-- 009: user-managed lifecycle for findings. Scanner evidence status remains untouched.
CREATE TABLE IF NOT EXISTS finding_states (
    audit_id UUID NOT NULL,
    finding_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'fixed', 'ignored')),
    ignore_reason TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (audit_id, finding_id),
    FOREIGN KEY (audit_id, finding_id)
        REFERENCES findings (audit_id, finding_id) ON DELETE CASCADE,
    CHECK (
        (status = 'ignored' AND length(trim(COALESCE(ignore_reason, ''))) > 0)
        OR (status <> 'ignored' AND ignore_reason IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS finding_states_status_idx
    ON finding_states (status, updated_at DESC);

-- Keep the table inaccessible through Supabase's public REST roles. The API uses
-- its server-side database connection and enforces actor ownership in SQL.
ALTER TABLE finding_states ENABLE ROW LEVEL SECURITY;
