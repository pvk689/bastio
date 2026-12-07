-- Initial schema.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE user_status AS ENUM ('active', 'disabled');
CREATE TYPE rule_effect AS ENUM ('allow', 'deny');

CREATE TABLE users (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_subject  TEXT UNIQUE,
    email             TEXT NOT NULL,
    display_name      TEXT NOT NULL DEFAULT '',
    status            user_status NOT NULL DEFAULT 'active',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at     TIMESTAMPTZ
);

-- "groups" is a window-frame keyword in PostgreSQL; keep it quoted everywhere.
CREATE TABLE "groups" (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    source      TEXT NOT NULL CHECK (source IN ('idp', 'local')),
    external_id TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE user_groups (
    user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id UUID NOT NULL REFERENCES "groups"(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE TABLE rules (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name           TEXT NOT NULL,
    priority       INTEGER NOT NULL DEFAULT 100,
    effect         rule_effect NOT NULL,
    subjects_json  JSONB NOT NULL DEFAULT '{"users":[],"groups":[]}'::jsonb,
    destinations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ports_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    protocols_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    time_window_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    device_posture_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE peers (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key  TEXT NOT NULL UNIQUE,
    assigned_ip INET NOT NULL UNIQUE,
    session_id  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    peer_id       UUID REFERENCES peers(id) ON DELETE SET NULL,
    policy_version INTEGER NOT NULL DEFAULT 0,
    issued_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ
);

ALTER TABLE peers ADD CONSTRAINT peers_session_fk
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL;

CREATE TABLE audit_events (
    id         BIGSERIAL PRIMARY KEY,
    actor_id   UUID,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    metadata   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_groups_group ON user_groups(group_id);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_audit_created ON audit_events(created_at DESC);
CREATE INDEX idx_rules_priority ON rules(priority) WHERE enabled;
