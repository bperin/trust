# PLAN-TRUST-001: Role→Authority compiler

**Version:** 1 (2026-12-24) · **Repo:** `/Users/brian/code/trust` (`dev@ad01a5b`, PR #20 dev→main pending CI) · **Authority:** Brian 2026-12-24 ("work on trust first, sort hierarchical authority and scope") · **Implementation:** not requested — planning only.

## Outcome

One pure function in `auth/httpauth` that compiles an `httpauth.RoleSet` (roles → parents → `namespace:name` permission strings, with `ns:*` / `*` wildcards) into a single provable `authority.Authority` grant: flattened capability closure, wildcard expansion through a consumer `CapabilityCatalog`, and strict scope handling. This is the bridge between the authoring vocabulary (RBAC roles) and the enforcement kernel (cryptographic `Authority` grants).

## Decisions (locked 2026-12-24)

- **Extend `auth/httpauth`, not a new sibling package** — it already owns `RoleSet` (`roles.go`) and the enforcement middleware (`huma.go`).
- **Flatten the role DAG to a capability closure.** Multi-parent inheritance is a set union, not a single delegation chain, so the compiler must NOT reuse `Authority.Parent` for RBAC inheritance. `Parent` stays reserved for content-addressed delegation (`delegation.Derive`).
- **Wildcards require a catalog.** `ns:*` / `*` expand only against an explicit `CapabilityCatalog`; an empty/absent catalog with a wildcard returns `ErrCapabilityCatalogRequired` — never silent pass-through.
- **Empty scope denies.** `authority.Scope`'s zero value means "unconstrained"; the compiler entrypoint overrides that and returns `ErrEmptyScope` on a nil/empty binding scope, so a grant cannot accidentally widen.
- **Output is unsigned.** `Proof` is zeroed; signing stays the caller's job (reuse existing `authority` signing/proof).

## Reuse-before-write (mandatory gate)

- Present: `authority.Authority` (`Capabilities []Capability{Namespace,Name}`, `Scope`, `Validity`, `DelegationConstraints`, `Status`, `Proof`), `delegation.Derive`/`VerifySubset` (no-escalation), `httpauth.RoleSet` (`Capabilities`, `Allows`, cycle/dup/unknown-parent rejection).
- Gap: wildcard → `Capability{Namespace,Name}` expansion + DAG-flatten → `Authority`. Decision: **extend** `httpauth`.
- Net shape: **+1 prod file +1 test file** (`auth/httpauth/compile.go` ~120 LOC, `compile_test.go` ~200 LOC). No new package, no deletion.

## Work

- **T001 — `CapabilityCatalog` + `CompileAuthorities`.** ✅ **Done (`dev@d3ece4a`)** — `CapabilityCatalog`, `CompileAuthority` (flatten + wildcard expansion + scope deny + sort), `RoleSet.Has`, 39 table-driven cases incl. no-escalation; `gofmt`/`build`/`vet`/`go test -race ./...` green.
  - Owned: `auth/httpauth/compile.go`, `auth/httpauth/compile_test.go`, `auth/httpauth/roles.go`.
  - Needs: `dev@ad01a5b` (has `authority`, `delegation`, `httpauth`).
  - Contract: `CapabilityCatalog` = the grantable universe (map/set of `authority.Capability`); `CompileAuthorities(roles *RoleSet, roleNames []string, catalog CapabilityCatalog, grant authority.Authority) (authority.Authority, error)` fills `grant.Capabilities` from the flattened+expanded closure, preserves `Subject`/`Scope`/`Validity`/`DelegationConstraints`/`Status`, zeroes `Proof`. Errors: `ErrCapabilityCatalogRequired`, `ErrEmptyScope`, `ErrUnknownRole` (+ reuses `RoleSet` errors).
  - Done when: table-driven + negative tests pass — multi-parent flatten, exact `ns:name` pass-through, `ns:*` and `*` expansion against a catalog, wildcard-without-catalog, empty-scope deny, unknown role, no-escalation vs a parent grant — and `go test -race ./auth/... && go vet ./auth/...` exit 0 in `/Users/brian/code/trust`.

## ADHD receipt

Worker `deepseek-account/deepseek-flash` (single delegated planning pass), 2026-12-24. Frames F1 role-compiler, F2 authority-only truth, F3 manifest-only, F4 `auth/httpauthadmin`, F5 companion `httpauthadmin` module, F6 single `auth/admin` kit, F7 consumer-owned admin, F8 git-native signed grants. Shortlist F1 + F5. Traps: multi-parent ≠ `Authority.Parent` chain (flatten closure); wildcards absent from `Authority` (needs catalog, no silent pass-through); HTTP/embed breaks `trust`/`auth` boundaries; admin drift into hosted IAM; empty scope = escalation. **Decision: F1 compiler in `auth/httpauth` (this plan), F5 admin module (PLAN-TRUST-002).**
