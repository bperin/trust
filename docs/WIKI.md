# Trust security model — architecture wiki

How the trust library's auth / authority / verification layers fit together, and how `retard` and `trakt`
consume them. One page; the detailed decisions live in `docs/adr/` and `docs/plans/`.

## 1. Two planes

| Plane | Question | Owner |
| --- | --- | --- |
| **Identity** | *who are you?* | login/signup, passkeys, sessions — `auth/password`, `auth/session`, `auth/oauth`, `auth/webauthn` |
| **Authority** | *what may you do, and from whom?* | `authority`, `delegation`, `verification`, `auth/httpauth` — **separate from login** |

An *agent* need not log in. It holds a **signed `Authority`** (the "this is who I am, this is what I may do,
check it against the registry" assertion) rooted in a parent key. Humans and agents both act on the authority plane.

## 2. The authority model

- **`httpauth.RoleSet`** — a strict **OpenZeppelin `AccessManager`-style admin tree**: each `Role{Name, Admin, Capabilities}` has exactly one `Admin` parent; capabilities are explicit (no inheritance); a root role has `Admin==""`. `NewRoleSet` rejects duplicates, unknown admins, cycles, multiple roots.
- **`httpauth.CompileAuthority(roles, roleNames, catalog, grant)`** — flattens the granted roles' explicit capabilities, expands `ns:*` / `*` against a `CapabilityCatalog`, rejects an empty scope and unknown roles, dedups/sorts, zeroes `Proof`.
- **`authority.Authority`** — `{Subject, Parent, Capabilities, Scope{resources,subjects,actions,organizations,geography,channels,timeWindow,quantity,monetary}, Validity, DelegationConstraints{MaxDepth}, Status, Proof{Algorithm,KeyID,Signature}}`.
- **`delegation.Derive(parent, spec)` / `VerifySubset(child, parent)`** — child must be a strict subset (capabilities ⊆, scope ⊆, validity ⊆, depth < parent's `MaxDepth`); no escalation, ever. `Parent` is the content hash of the parent authority → provenance.
- **Multi-level humans→humans→agents**: the same `Derive` chain; the root is a human/org authority.

## 3. The verification pipeline (`verification.Engine.Verify`)

15 ordered checks: structural · signature · authorization · authority_proof · chain_link · root_authority ·
temporal · revocation · identity · key_binding · evidence · provenance · commitment · single_use · x509_binding.

- **chain_link** enforces the content-addressed `Parent` + `VerifySubset`, requires the parent to hold `CapabilityDelegate`, and binds each child's signer to the parent's `Subject`.
- **x509_binding** (optional): `Inputs.X509` supplies a certificate chain as an alternative identity proof — `identity/x509.VerifyPath` validates it, the leaf key binds to the root hop's key, and the leaf SAN (URI/DNS) must equal the root `Subject`. With `WithRequireIdentity`, a DID resolver **or** a verified X.509 identity satisfies the identity requirement.
- **WithRequireIdentity()** makes identity + key-binding fail-closed: a nil resolver/history is a failure, not a silent pass.
- Every check has a sentinel error; `Result.Valid` is true only when zero failures were recorded.

## 4. Crypto and crypto-agility

- **Signature dispatch** (`signature`): EdDSA · ES256K (secp256k1) · ES256/ES384 (ECDSA P-256/P-384) · PS256/384/512 (RSA-PSS) · **RS256/384/512 verify-only** (RSA-PKCS1 v1.5 — signing disabled with `ErrSigningDisabled`) · **ML-DSA-44/65/87** (Dilithium, FIPS 204).
- **KEM/envelope**: ML-KEM (FIPS 203) + X25519; `crypto/aead` (AES-256-GCM / XChaCha20-Poly1305), `crypto/hkdf`, BLAKE3.
- **Crypto-agility**: every proof records `Algorithm` + `KeyID`; verification resolves the algorithm **from the key** (`AlgorithmForPublicKey`), never from a token header. `Algorithm` integers are **append-only** — never renumber (they are JSON on the wire). Rotate = sign new proofs with the new algorithm; old proofs still verify.
- Post-quantum is available today: ML-DSA (signature), SLH-DSA (signature), ML-KEM (KEM). AR/RS* verification for legacy interop; PKCS1 signing refused.

## 5. Revocation, single-use, anti-spoof

- **Instant revocation**: `Authority.StatusRevoked` / `StatusSuperseded` / `StatusExpired` is checked on every verification (`checkRevocation`) — not a cached token. Revoke → the next action fails.
- **Single-use**: `attestation.Attestation.Nonce` (32-byte `crypto/rand`) + `verification.CheckSingleUse` + a consumer-supplied `SpentChecker`. Fail-closed: empty nonce with a checker → `ErrReplay`.
- **Anti-spoof**: signature (algorithm pinned, low-S canonicalised) + identity binding (`checkKeyBinding`: key ↔ DID, constant-time) + signer-to-parent-subject binding.

## 6. On-chain anchor (the trakt moat) — ADR-0002

Centralised databases can't be trusted; anchor the *state* on-chain, keep the *rules* off-chain:

- On-chain: a **Merkle root** (or signed claim) of the live authority set, timestamped; **no PII** — subjects are DIDs / public keys. secp256k1 identity signature (`ecrecover`).
- Off-chain: the authority proofs (rotatable algorithms), verified by `verification` + `merkle` + `commitment`.
- Revocation → publish a new root excluding the revoked authority (in-transaction).
- Provenance: `Authority.Parent` chain → root human → the anchored root.

## 7. The admin surface

The admin UI is the consumer's own page (retard's `/admin` → **Users & Roles**), fed by
`GET /api/roles` + `GET /api/auth/permissions` (`available` = the consumer's live Huma scopes):
a Role × Capability matrix, role editor (admin parent + capability checkboxes), user CRUD.
Role edits reload the live role tree immediately.

`auth/httpauthadmin` (embedded `Store` + `NewAdminHandler` + UI) still exists as a standalone
store-level role API, but it carries no bearer/`CanManage` gate — do not mount it unauthenticated.
`Auth.AdminHandler()` is the same surface; neither is mounted by `Auth.Mount`.

## 8. Consumer wiring (retard / trakt) — summary

Full guide: [INTEGRATION.md](INTEGRATION.md).

1. `require github.com/bperin/trust@v0.8.8`.
2. `trustauth init --dsn "$DSN" [--bootstrap-admin email:password]` (or `users.Migrate(ctx, pool)` at startup).
3. `users.NewStore(pool)` → `users.BootBootstrapAdmin(...)` → `users.NewAuth(ctx, store, users.AuthConfig{Secret, TTL, Issuer, Audience, AuthoritySecret})`.
4. `auth.Mount(api)` on the consumer's Huma API (before registering your ops) — installs
   `httpauth.NewHumaMiddleware` (Bearer → verify → resolve/auth_version → RoleSet capabilities) and
   registers `/api/auth/*`, `/api/roles`, `/api/users`. Declare your scopes in Huma `Security`.
5. Login returns `{token, expiresAt, user, authority:{root, leaf}}`; `VerifyAuthority` checks the
   signed root→leaf chain (ADR-0003). Management is the role admin tree (`RoleSet.CanManage`),
   not a capability; `users:write` does not exist.

## 9. Architecture graph (codebase-memory)

The architecture view is read from the indexed code graph maintained by
[codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp), not hand-drawn:

```
codebase-memory-mcp cli index_repository --repo-path . --name trust --mode moderate --persistence true
codebase-memory-mcp cli get_architecture --project trust --aspects all
```

It derives layers, clusters, hotspots, routes and system structure from the CALLS/IMPORTS graph.
Snapshot: [`architecture-graph.md`](architecture-graph.md). CBM Lens serves the interactive
architecture map: `codebase-memory-mcp daemon start --open --port=9749` → `?project=trust`.

## Where to look

- Decisions: [ADR-0001](adr/0001-ownership-boundary.md) · [ADR-0002](adr/0002-agent-access-control.md) · [ADR-0003 session authority + chain anchor](adr/0003-session-authority-and-chain-anchor.md).
- Plans: [`docs/plans/INDEX.md`](plans/INDEX.md).
- Package map: [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) · algorithms: [`ALGORITHMS.md`](https://github.com/bperin/trust/blob/main/ALGORITHMS.md).
