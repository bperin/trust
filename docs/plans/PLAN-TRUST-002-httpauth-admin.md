# PLAN-TRUST-002: Embeddable `httpauthadmin` admin surface

**Version:** 2 (2026-12-25 · same-module `auth/httpauthadmin`) · **Repo:** `/Users/brian/code/trust` · **Authority:** Brian 2026-12-24 ("build a light frontend so we don't repeat this all over the place")

## Outcome

A stateless `auth/httpauthadmin` package in the same Go module that ships a `//go:embed` self-contained admin UI plus an `http.Handler` for managing roles × capabilities. Consumers mount the handler on their own mux and supply a `Store`, subject lookup, and admin auth — so `retard`, `strataproof`, `trakt` stop rebuilding this UI.

## Decisions (locked 2026-12-25)

- **Same-module `auth/httpauthadmin`, not a nested module.** `auth/httpauth` already owns HTTP middleware (`Authenticate`, `RequireCapabilities`, `NewHumaMiddleware`), and the "No HTTP. No DB." rule applies to the `trust` crypto *core*, not `auth`. A nested module would drag in the unresolved multi-module release convention.
- **Developer/operator admin, not an end-user UI.** A simple, visible tool for the people wiring roles/scope into their service.
- **Trust is stateless — owns no database.** `Store` interface (consumer-supplied persistence) + `http.Handler`; consumer supplies the store, subject directory, and admin auth (wrap with `httpauth.NewHumaMiddleware`). No sessions/CSRF/audit/DB in the library.
- **Zero-drift permission surface:** capability toggles derive from the consumer's declared scopes (`httpauth.CollectCapabilities`) + `CapabilityCatalog`, never hand-maintained.

## Reuse-before-write

- Present: `httpauth.NewHumaMiddleware`, `httpauth.CollectCapabilities`, `httpauth.RoleSet`, `httpauth.CompileAuthority`.
- Gap: a reusable, embeddable admin surface. Decision: **new `auth/httpauthadmin` package** (thin transport at the edge of `auth`).
- Net shape: **+1 package** (`auth/httpauthadmin/admin.go`, `auth/httpauthadmin/ui/*` embedded assets, `auth/httpauthadmin/admin_test.go`). No change to `trust` core.

## Work

- **T002 — admin handler + embedded UI + `Store` interface.**
  - Owned: `auth/httpauthadmin/*`.
  - Needs: TRUST-001 on `dev` (landed `fc92e6a`).
  - Contract: `Store` (consumer-side interface, ≤5 methods) + `NewAdminHandler(store Store, options) http.Handler` + `//go:embed ui` static page (roles × capability matrix, hierarchy editor).
  - Done when: `go build ./...`, `go vet ./...`, `go test -race ./...` exit 0, and an `httptest` smoke mounts the handler against an **ephemeral in-memory `Store` fake** (no external DB/container), serves the admin page, and round-trips one role create/read.

## ADHD receipt

Same pass as TRUST-001 (F1 + F5). Revised 2026-12-25: F5 companion module → same-module `auth/httpauthadmin` (avoids multi-module release; `auth` already owns HTTP).
