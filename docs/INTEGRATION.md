# Consumer integration — how a service hooks into trust's auth plane

For a consumer such as `retard` (reference implementation) or a future `trakt` API. Short version:
**give trust the same Postgres DSN; trust owns the schema, the store, the Huma middleware, and the
auth/roles/users operations.** You keep your own tables, your own Huma operations and your UI.

## What you get / what you keep

| trust (`auth/users`, `cmd/trustauth`) | consumer |
| --- | --- |
| schema: `roles`, `users`, `user_events`, ledgers (`trust_auth_migrations`) | your own tables + migrations (own ledger, same DB) |
| `users.Store` (sqlc), `Auth` (DevSigner JWT, login, lockout, audit, RoleSet `CanManage`), authority chain | your operations, their Huma `Security` scopes, your vocabulary |
| HTTP ops `/api/auth/*`, `/api/roles`, `/api/users` + `httpauth.NewHumaMiddleware` | `/admin` UI (or any client) |
| `trustauth init --dsn` + `users.Migrate` | when you call them; your env/config |

## 1. Dependency

```go
require github.com/bperin/trust v0.8.8
```

## 2. Lay out the schema (same DSN as your app DB)

```sh
trustauth init --dsn "$RETARD_DATABASE_URL" --bootstrap-admin "admin@example.test:smoke-pass"
# applied 001_users
# applied 002_users_bootstrap
# root admin: created or promoted admin@example.test (role admin)
```

- `trustauth init` is idempotent: a second run prints `skipped …` and "root admin unchanged".
- `--bootstrap-admin` creates a **final** (`bootstrap=false`) root admin — a following boot is clean.
- `trustauth init` does **not** create the database; the DSN's database must exist.
- The in-process safety net is idempotent too: call `users.Migrate(ctx, pool)` at startup.

## 3. Build the auth layer at startup

```go
store := users.NewStore(pool)                         // *pgxpool.Pool from your app's DSN
users.Migrate(ctx, pool)                              // embedded migrations + ledger (no-op if init ran)

boot, err := users.BootBootstrapAdmin(ctx, store, cfg.BootstrapAdmin) // deployer path; "" = no-op
// boot.Created / boot.SignedAway / boot.Armed — log them; Armed is a warning

auth, err := users.NewAuth(ctx, store, users.AuthConfig{
    Secret:         []byte(cfg.JWTSecret),            // session JWT key (HKDF → Ed25519)
    TTL:            cfg.TokenTTL,                     // e.g. 12h
    Issuer:         "retard",                         // your product values
    Audience:       "retard-api",
    AuthoritySecret: []byte(cfg.AuthoritySecret),     // org-root key material (separate from JWT key)
})
```

`RETARD_BOOTSTRAP_ADMIN` (deployer) is the OZ `deployer`: it is **auto signed away** (disabled,
`auth_version` bumped, audited) the moment another root admin exists; a boot that would leave it
solely armed fails; `trustauth init --bootstrap-admin` is the final-root alternative.
`POST /api/auth/renounce` is `renounceRole` (self only, last-admin → 409).

## 4. Mount on your Huma API (the HTTP layer is Huma for both sides)

```go
// consumer side: a one-method seam, so your discovery package does not import trust's users.
type AuthMounter interface{ Mount(api huma.API) }

// RegisterDiscoveryAPI: if deps.Auth != nil { deps.Auth.Mount(api) }  // BEFORE your ops
```

`users.Auth.Mount(api)` installs `httpauth.NewHumaMiddleware` on the Huma API (Bearer →
`DevSigner.Verify` → `Resolve` user/auth_version/status → `RoleSet` capability check) and registers
trust's ops on the same API. It must run **before** your operations are registered (Huma snapshots
the middleware chain at registration).

Declare scopes on your operations in Huma `Security` — this is the capability catalog:

```go
huma.Register(api, huma.Operation{
    OperationID: "listSeries", Method: http.MethodGet, Path: "/api/series",
    Security: []map[string][]string{{"bearer": {"series:read"}}},
}, h.listSeries)
```

`GET /api/auth/permissions` reports the caller's `capabilities` **and** the live `available` list
(`httpauth.CollectCapabilities(api.OpenAPI(), "bearer")`) — the admin UI's Role × Capability
matrix is built from those, so a new consumer scope appears with zero drift.

## 5. Endpoints registered by `auth.Mount`

| Method | Path | Security | Notes |
| --- | --- | --- | --- |
| POST | `/api/auth/login` | public | `{email,password}` → `{token, expiresAt, user, authority}`; 401 generic; 429 + `Retry-After` after 5 failures/email (5 min, per-process, in-memory) |
| GET | `/api/auth/me` | `bearer: {}` | caller user; `Cache-Control: no-store` |
| GET | `/api/auth/permissions` | `bearer: {}` | `{role, capabilities, available}` |
| POST | `/api/auth/authority` | `bearer: {}` | fresh `{authority:{root,leaf}}` for the caller |
| POST | `/api/auth/renounce` | `bearer: {}` | self-renounce (disables own account); last-admin → 409 |
| GET | `/api/roles` | `users:read` | `{roles:[{name,admin,capabilities}]}` |
| PUT | `/api/roles/{name}` | `bearer: {}` + `CanManage` | `{admin, capabilities}`; capability subset for non-root |
| DELETE | `/api/roles/{name}` | `bearer: {}` + `CanManage` | in-use/child → 409 |
| GET | `/api/users`, `/api/users/{id}` | `users:read` | never returns password material |
| POST | `/api/users` | `bearer: {}` + `CanManage(role)` | `{email,password,displayName?,role}` |
| PATCH | `/api/users/{id}` | `bearer: {}` + `CanManage` | `{displayName,role,status,password}` — one tx |
| DELETE | `/api/users/{id}` | `bearer: {}` + `CanManage` | last-admin → 409 |

`users:write` **does not exist** — management is the role admin tree (`RoleSet.CanManage`), not a
capability. A non-root manager can only grant capabilities its own role holds.

## 6. The authority chain

Login returns `authority: {root, leaf}` (`authority.Authority`, org-root-signed); `POST
/api/auth/authority` re-mints it. Verify with:

```go
err := auth.VerifyAuthority(ctx, chain, userID, time.Now())
```

Validation: both authorities `authority.Validate`d; both proofs against the root public key
(`auth.AuthorityRootPublicKey()`); `leaf.Parent == hash(root)`; `delegation.VerifySubset`; subject;
active; validity windows; `NotAfter ≤ now+TTL`; active user; leaf capabilities ⊆ the subject's
current role capabilities; fail closed while degraded. See
[ADR-0003](adr/0003-session-authority-and-chain-anchor.md).

**Enforcement today** still reads the `RoleSet` capability set (`httpauth` middleware); the leaf is
issued and verified alongside. Swapping the capability decision to the verified leaf is the next
step (ADR-0003 roadmap).

## 7. What the consumer must NOT do

- Do not write trust's tables directly (`roles`, `users`, `user_events`, `trust_auth_migrations`).
- Do not mount `Auth.AdminHandler()` unauthenticated — it is a store-level role API (no `CanManage`,
  no bearer). It is **not** mounted by `Auth.Mount`; retard uses its own Next.js `/admin` UI.
- Do not treat a capability as management authority — the tree decides.
- Do not reuse `users.SchemeName` for a different Huma security scheme name without telling
  `CollectCapabilities`.

## 8. Reference implementation — `retard`

- `cmd/retard/serve.go`: `users.Migrate` → `users.NewStore` → `BootBootstrapAdmin` → `NewAuth` →
  `ServeOptions.Auth`.
- `internal/discovery/handlers.go`: `AuthMounter` seam; `RegisterDiscoveryAPI` calls `Mount`;
  `Security` scopes `series:read`, `correlations:read`, `search:read`, `writer:write`, `users:read`.
- `app/admin/`: Next.js **Users & Roles** tab (role × capability matrix from `/api/roles` +
  `/api/auth/permissions`, role editor, user CRUD, last-admin 409 surfaced).
- `scripts/verify-admin-live.mjs`: live E2E (login, lockout, role edit, last-admin, signed media,
  bearer 401/403).
