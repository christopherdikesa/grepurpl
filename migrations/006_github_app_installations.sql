-- 006: actor-scoped GitHub App installations and one-time setup callbacks.
-- These tables contain account linkage metadata, not GitHub access tokens.
CREATE TABLE IF NOT EXISTS github_app_installations (
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    account_login text NOT NULL CHECK (length(trim(account_login)) BETWEEN 1 AND 255),
    account_id bigint NOT NULL CHECK (account_id > 0),
    installation_id bigint NOT NULL CHECK (installation_id > 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_id, account_login)
);

CREATE TABLE IF NOT EXISTS github_app_setup_states (
    state_hash text PRIMARY KEY CHECK (length(state_hash) = 64),
    actor_id text NOT NULL CHECK (length(trim(actor_id)) BETWEEN 1 AND 200),
    repository_owner text NOT NULL,
    repository_name text NOT NULL,
    audit_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS github_app_setup_states_expiry_idx
    ON github_app_setup_states (expires_at);

ALTER TABLE github_app_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_app_setup_states ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON github_app_installations, github_app_setup_states FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON github_app_installations, github_app_setup_states FROM authenticated;
    END IF;
END $$;
