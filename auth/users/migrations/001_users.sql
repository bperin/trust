-- Users, role tree, and audit trail for the admin API. Roles form an
-- OpenZeppelin admin tree: each role names its single parent in admin
-- ('' = root) and lists its own explicit capabilities.

CREATE TABLE IF NOT EXISTS roles (
    name         TEXT PRIMARY KEY,
    admin        TEXT NOT NULL DEFAULT '',
    capabilities TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (admin <> name)
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL REFERENCES roles (name),
    auth_version  INTEGER NOT NULL DEFAULT 1,
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_events (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Root of the admin tree; its capabilities cover the API scopes declared in Huma.
-- Management authority comes from the admin tree, never from users:write.
INSERT INTO roles (name, admin, capabilities) VALUES (
    'admin', '',
    ARRAY['correlations:read', 'search:read', 'series:read', 'users:read', 'writer:write']
) ON CONFLICT (name) DO NOTHING;

CREATE INDEX IF NOT EXISTS users_role_idx ON users (role);
CREATE INDEX IF NOT EXISTS user_events_user_id_id_idx ON user_events (user_id, id);
