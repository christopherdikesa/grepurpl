-- 005: proof of control and public badges.
-- Keep these tables private: Supabase exposes public-schema tables through REST.
CREATE TABLE IF NOT EXISTS ownership_claims (
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    kind text NOT NULL CHECK (kind IN ('domain', 'github')),
    target text NOT NULL,
    token text NOT NULL,
    verified_at timestamptz,
    PRIMARY KEY (actor_id, kind, target)
);

CREATE TABLE IF NOT EXISTS badges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    kind text NOT NULL CHECK (kind IN ('domain', 'github')),
    target text NOT NULL,
    UNIQUE (actor_id, kind, target)
);

ALTER TABLE ownership_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE badges ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON ownership_claims, badges FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON ownership_claims, badges FROM authenticated;
    END IF;
END $$;
