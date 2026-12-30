-- 008: repositories each user has proven access to through GitHub, and one-time states.
-- No GitHub token is ever stored.
CREATE TABLE IF NOT EXISTS github_user_repositories (
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    full_name text NOT NULL,
    installation_id bigint NOT NULL CHECK (installation_id > 0),
    private boolean NOT NULL,
    default_branch text,
    can_push boolean NOT NULL,
    synced_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_id, full_name)
);

CREATE TABLE IF NOT EXISTS github_connect_states (
    state_hash text PRIMARY KEY CHECK (length(state_hash) = 64),
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    audit_id uuid,
    expires_at timestamptz NOT NULL
);

ALTER TABLE github_user_repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_connect_states ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON github_user_repositories, github_connect_states FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON github_user_repositories, github_connect_states FROM authenticated;
    END IF;
END $$;
