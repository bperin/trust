# PLAN-TRUST-002: Embeddable `httpauthadmin` module

**Version:** 1 (2026-12-24) · **Repo:** `/Users/brian/code/trust` · **Authority:** Brian 2026-12-24 ("build a light frontend for it so we don't repeat this all over the place") · **Implementation:** not requested — planning only.

## Outcome

A companion Go module in the trust repo (`github.com/bperin/trust/httpauthadmin`, own `go.mod`) that ships a `//go:embed` self-contained admin UI plus an `http.Handler` for managing roles × capabilities × scope. Consumers mount the handler on their own mux and supply persistence, subject lookup, and admin authentication — so `retard`, `strataproof`, `trakt` stop rebuilding this UI.

## Decisions (locked 2026-12-24)

- **Companion nested module, not a `trust`/`auth` package** — keeps HTTP + assets out of the crypto core (`trust` = "No HTTP. No DB.") and out of `auth` (non-goal "does not own HTTP routes").
- **Developer/operator admin, not an end-user UI.** The page is a simple, visible tool for the people wiring roles/scope into their service — never a user-facing product screen.
- **Trust is stateless — the module owns no database.** It exposes a `Store` interface (list/upsert roles, scopes, bindings) + `http.Handler`; the consumer supplies persistence (Postgres/Redis/…) and the subject directory, and wraps the handler with its own `httpauth.NewHumaMiddleware` for admin auth. No sessions/CSRF/audit/DB in the library.
- **Zero-drift permission surface:** the UI's capability toggles are derived from the consumer's declared scopes (reuse `httpauth.CollectCapabilities`) and the `CapabilityCatalog` from TRUST-001, never hand-maintained.
- **Open question (already in PRODUCT.md "current product questions"):** the multi-module tag/release convention — deferred to the release work, not this plan.

## Reuse-before-write

- Present: `httpauth.NewHumaMiddleware`, `httpauth.CollectCapabilities`, `httpauth.RoleSet`, TRUST-001 `CompileAuthorities`.
- Gap: a reusable, embeddable admin surface. Decision: **new companion module** (transport adapter at the edge).
- Net shape: **+1 module** (`httpauthadmin/go.mod`, `httpauthadmin/admin.go`, `httpauthadmin/ui/` embedded assets, `httpauthadmin/admin_test.go`). No change to `trust`/`auth`.

## Work

- **T002 — admin handler + embedded UI + `Store` interface.**
  - Owned: `httpauthadmin/*`.
  - Needs: TRUST-001 landed on `dev`.
  - Contract: `Store` (consumer-side interface, ≤5 methods) + `NewAdminHandler(store Store, options) http.Handler` + `//go:embed ui` static page (roles × scope matrix, hierarchy editor).
  - Done when: `go build ./...`, `go vet ./...`, `go test -race ./...` exit 0 in `httpauthadmin/`, and an `httptest` smoke mounts the handler against an **ephemeral in-memory `Store` fake** (no external DB/container), serves the admin page, and round-trips one role create/read. A real DB/container is never required — trust stays stateless.

## ADHD receipt

Same pass as TRUST-001 (F1 + F5). Boundary decision: F5 companion module over F4 (same-module `auth/httpauthadmin`) to honor "No HTTP. No DB." and the `auth` non-goal.
