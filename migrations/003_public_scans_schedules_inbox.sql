-- 003: anonymous public scans (traction), scheduled scans, agent inbox, and Supabase hardening.
-- Idempotent.

CREATE TABLE IF NOT EXISTS public_scans (
    audit_id   UUID PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
    ip_hash    TEXT NOT NULL,              -- salted daily hash, never a raw IP
    repository TEXT NOT NULL,              -- public owner/name only
    claimed_by TEXT,                       -- user id once the visitor signs in
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS public_scans_ip_idx ON public_scans (ip_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS public_scans_day_idx ON public_scans (created_at);

CREATE TABLE IF NOT EXISTS schedules (
    id             UUID PRIMARY KEY,
    actor_id       TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 200),
    repository     TEXT NOT NULL,
    source_ref     TEXT NOT NULL,
    interval_hours INTEGER NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    engines        TEXT[] NOT NULL,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    next_run_at    TIMESTAMPTZ NOT NULL,
    last_audit_id  UUID REFERENCES audits(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (actor_id, source_ref)
);
CREATE INDEX IF NOT EXISTS schedules_due_idx ON schedules (next_run_at) WHERE enabled;

CREATE TABLE IF NOT EXISTS inbox_messages (
    id          UUID PRIMARY KEY,
    actor_id    TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 200),
    sender      TEXT NOT NULL CHECK (sender IN ('user', 'red', 'blue', 'green', 'yellow')),
    in_reply_to UUID,
    body        TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS inbox_actor_idx ON inbox_messages (actor_id, created_at DESC);

-- Supabase exposes every table of the public schema through its REST API using the anon and
-- authenticated keys. Row-level security with NO policy makes these tables unreachable from
-- those keys; the Cerbere API connects as the database owner and enforces tenancy itself.
ALTER TABLE audits         ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public_scans   ENABLE ROW LEVEL SECURITY;
ALTER TABLE schedules      ENABLE ROW LEVEL SECURITY;
ALTER TABLE inbox_messages ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON audits, findings, public_scans, schedules, inbox_messages FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON audits, findings, public_scans, schedules, inbox_messages FROM authenticated;
    END IF;
END $$;
