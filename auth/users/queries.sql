-- Users, role tree, and audit queries. Every SELECT lists explicit columns so
-- generated row structs stay within the twelve-field hygiene limit.

-- name: ListUsers :many
SELECT
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap
FROM users
ORDER BY email, id;

-- name: GetUser :one
SELECT
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap
FROM users
WHERE id = $1;

-- name: GetUserByEmail :one
SELECT
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap
FROM users
WHERE email = $1;

-- name: GetUserForUpdate :one
SELECT
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap
FROM users
WHERE id = $1
FOR UPDATE;

-- name: InsertUser :one
INSERT INTO users (id, email, display_name, password_hash, role, status, bootstrap)
VALUES ($1, $2, $3, $4, $5, 'active', $6)
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: SetUserBootstrap :one
UPDATE users
SET bootstrap = $2,
    updated_at = now()
WHERE id = $1
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: UpdateUserPassword :one
UPDATE users
SET password_hash = $2,
    auth_version = auth_version + 1,
    updated_at = now()
WHERE id = $1
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: UpdateUserRole :one
UPDATE users
SET role = $2,
    auth_version = auth_version + 1,
    updated_at = now()
WHERE id = $1
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: UpdateUserStatus :one
UPDATE users
SET status = $2,
    auth_version = auth_version + 1,
    updated_at = now()
WHERE id = $1
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: UpdateUserDisplayName :one
UPDATE users
SET display_name = $2,
    updated_at = now()
WHERE id = $1
RETURNING
    id,
    email,
    display_name,
    password_hash,
    role,
    auth_version,
    status,
    created_at,
    updated_at,
    bootstrap;

-- name: DeleteUser :execrows
DELETE FROM users WHERE id = $1;

-- name: LockRoleTree :exec
SELECT pg_advisory_xact_lock(hashtextextended('trust_role_tree', 0));

-- name: LockRoles :many
SELECT
    name,
    admin,
    capabilities,
    created_at,
    updated_at
FROM roles
ORDER BY name
FOR UPDATE;

-- name: ListRoles :many
SELECT
    name,
    admin,
    capabilities,
    created_at,
    updated_at
FROM roles
ORDER BY name;

-- name: GetRole :one
SELECT
    name,
    admin,
    capabilities,
    created_at,
    updated_at
FROM roles
WHERE name = $1;

-- name: UpsertRole :one
INSERT INTO roles (name, admin, capabilities)
VALUES ($1, $2, $3)
ON CONFLICT (name) DO UPDATE SET
    admin = EXCLUDED.admin,
    capabilities = EXCLUDED.capabilities,
    updated_at = now()
RETURNING
    name,
    admin,
    capabilities,
    created_at,
    updated_at;

-- name: DeleteRole :execrows
DELETE FROM roles WHERE name = $1;

-- name: CountRoleChildren :one
SELECT count(*) FROM roles WHERE admin = $1;

-- name: CountRoleUsers :one
SELECT count(*) FROM users WHERE role = $1;

-- name: CountActiveRootUsers :one
SELECT count(*) FROM users
WHERE status = 'active' AND role = ANY(sqlc.arg(roles)::text[]);

-- name: AppendUserEvent :one
INSERT INTO user_events (user_id, kind, actor, detail)
VALUES ($1, $2, $3, $4)
RETURNING
    id,
    user_id,
    kind,
    actor,
    detail,
    created_at;

-- name: ListUserEvents :many
SELECT
    id,
    user_id,
    kind,
    actor,
    detail,
    created_at
FROM user_events
WHERE user_id = $1
ORDER BY id;
