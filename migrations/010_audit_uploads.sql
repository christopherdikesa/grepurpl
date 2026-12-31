-- 010: keep uploaded archives in the database until a worker on another host takes them.
CREATE TABLE IF NOT EXISTS audit_uploads (
    audit_id UUID PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
    content  BYTEA NOT NULL
);
ALTER TABLE audit_uploads ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON audit_uploads FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON audit_uploads FROM authenticated;
    END IF;
END $$;
