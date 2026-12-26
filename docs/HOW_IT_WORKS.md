# How it works — the security model, diagram first

What is actually going on: **an action is allowed if it carries a signed authority chain that
proves it.** Everything else (roles, sessions, revocation, on-chain anchors) is machinery around
that sentence. Read this with `docs/WIKI.md` (the reference) and `docs/ARCHITECTURE.md` (packages).

## 1. The idea

```
action  =  attestation (who did what, with evidence)
           + authority chain (proves the key may do it)
           + verification (15 checks → yes / no)
```

- An **`authority.Authority`** says: *subject* may do *capabilities*, within *scope*, until
  *validity*, and may delegate down to *MaxDepth*. It is signed by the key of whoever granted it.
- Each authority points at its **parent** by content hash — so a chain is tamper-evident, and
  lineage is provenance.
- **`verification.Engine.Verify`** walks the chain leaf → root and returns `Result.Valid`.
  No database, no token cache, no session store: the proof is the credential.

## 2. Where things live (5 layers)

```mermaid
flowchart TB
  subgraph P["1 · primitives — crypto/*, signature"]
    sig["signature: EdDSA · ES256K · ES256/ES384 · PS256/384/512 · RS* verify-only · ML-DSA-44/65/87"]
    cr["crypto: ed25519 · ecdsa · secp256k1 · rsa · mldsa · slhdsa · mlkem · aead · hkdf · hash (BLAKE3)"]
  end
  subgraph I["2 · identity — identity/*"]
    id["DID (did, did:pkh) · JWK (OKP, EC, RSA, AKP) · X.509"]
  end
  subgraph A["3 · authority — authority, delegation, attestation, verification"]
    au["Authority{subject, parent, capabilities, scope, validity, maxDepth, status, proof}"]
    de["delegation: DeriveSigned · Chain · Rotate (subset-preserving)"]
    ve["verification.Engine.Verify — 15 checks"]
    at["attestation: a signed action + evidence + nonce"]
  end
  subgraph C["4 · anchor — chain/*, merkle, commitment"]
    ch["Merkle root → on-chain commitment; revocation = new root"]
  end
  subgraph H["5 · session plane — auth/users, auth/httpauth, cmd/trustauth"]
    ht["schema+store (pgx/sqlc) · DevSigner JWT · RoleSet admin tree · CanManage · root→leaf authority · NewHumaMiddleware"]
  end
  P --> I --> A --> C
  A --> H
  H -. "consumers: retard / trakt" .-> A
```

> **ADR-0001 amended by ADR-0003:** trust also ships the session plane — `auth/users`
> (Postgres schema + store + Huma middleware + auth/roles/users ops) and the `trustauth` binary —
> so the admin-tree rule and its enforcement have one owner. Consumers still own the product
> vocabulary: what a capability *means*, which scopes exist (declared in their Huma `Security`),
> the UI, and the anchor policy.

## 3. The authority chain (delegation)

```mermaid
flowchart LR
  R["org root key<br/>(HSM / gapped signer)"] -->|signs child| O["operational key"]
  O -->|signs child| K["agent key"]
  K -->|signs| T["attestation:<br/>'I did X at T'"]
```

`delegation.DeriveSigned(parent, spec, parentSigner, keyID)` enforces, before signing:

- child capabilities ⊆ parent capabilities; child scope ⊆ parent scope; child validity ⊆ parent validity;
- child depth < parent `MaxDepth`; parent must hold `CapabilityDelegate`;
- `Parent` = parent's canonical hash; the child must be signed by the parent's **subject key**.

`delegation.Chain` builds root → operational → agent and returns leaf→root for
`Engine.Verify`; `Rotate` re-signs a link with a new key. Revoke any hop (`StatusRevoked`) →
that hop and everything below fail verification (`check_revocation`).

## 4. Verification — the 15 checks (`verification.Engine.Verify`)

```
 1 structural     2 signature     3 authorization   4 authority_proof   5 chain_link
 6 root_authority 7 temporal      8 revocation      9 identity         10 key_binding
11 evidence      12 provenance   13 commitment     14 single_use      15 x509_binding
```

```mermaid
flowchart LR
  in["Inputs: attestation, signing key, chain(leaf→root), resolver, versions, evidence, commitments, spent, now"]
  in --> s1["1 structural → 2 signature → 3 authorization → 4 authority_proof → 5 chain_link"]
  s1 --> s2["6 root_authority → 7 temporal → 8 revocation → 9 identity → 10 key_binding"]
  s2 --> s3["11 evidence → 12 provenance → 13 commitment → 14 single_use → 15 x509_binding"]
  s3 --> out{"Result.Valid"}
```

- **chain_link**: `Parent` hash + `VerifySubset` + parent has `CapabilityDelegate` + child signer
  binds to the parent's `Subject`.
- **identity / key_binding**: attestation key ↔ DID document (DID resolver) — or a verified
  X.509 identity (`x509_binding`). `WithRequireIdentity` makes a missing resolver fail closed.
- **single_use**: `attestation.Nonce` + consumer `SpentChecker` → replay refused (`ErrReplay`).
- **revocation**: `StatusRevoked`/`StatusSuperseded` checked on every call — this is the instant
  revocation, not a token expiry.

## 5. HTTP session in retard — how a request is decided

The Bearer JWT is the **identity** envelope (who), *not* the authority. Roles live in Postgres
and the admin tree decides management.

```mermaid
sequenceDiagram
  participant B as Browser /admin
  participant H as Huma API (discovery + users)
  participant S as users.Store (Postgres)
  participant D as httpauth.DevSigner (EdDSA)
  B->>H: POST /api/auth/login {email, password}
  H->>S: GetUserByEmail → bcrypt verify → status active?
  S-->>H: User{id, role, auth_version}
  H->>D: Mint(sub=id, ver=auth_version, ttl)
  D-->>B: Bearer JWT
  B->>H: GET /api/series  Authorization: Bearer
  H->>D: Verify(token) → Identity{sub, ver}
  H->>S: Resolve(sub) → User; ver == auth_version? active?
  H->>H: RoleSet.AllowsRoles(role, "series:read")?
  H-->>B: 200 / 401 (no token) / 403 (capability or stale)
```

- `auth_version` bump (password, role, status change) revokes the old token immediately.
- Discovery ops carry `Security: bearer: {scope}` (series:read, writer:write, …) in the Huma
  OpenAPI; `httpauth.NewHumaMiddleware` enforces them before a handler runs.
- `users:write` is **not** a capability. Management is the role tree (next section).

## 5b. The session authority chain (root → user leaf)

The session is not just "a role string in a JWT". Login (and `POST /api/auth/authority`) mints a
signed `AuthorityChain{Root, Leaf}` — the `authority.Authority` model from section 3, used for real:

```mermaid
flowchart LR
  R["org root — AuthoritySecret (HKDF → Ed25519)<br/>subject org:root · caps = union of role caps + trust:delegate · 10y · MaxDepth 3"]
  -->|delegation.DeriveSigned| L["user leaf<br/>subject = user.ID · caps = role caps · validity now→token expiry · MaxDepth 0"]
```

- **Root**: `authority.SignAuthority(root, rootSigner, "org-root")`.
- **Leaf**: `delegation.DeriveSigned(root, spec, rootSigner, "org-root")` → `Parent` = hash(root).
- **`Auth.VerifyAuthority(ctx, chain, subject, now)`**: `authority.Validate` both; proof of both
  against `Auth.AuthorityRootPublicKey()`; `leaf.Parent == hash(root)`; `delegation.VerifySubset`;
  subject bind; active status; validity windows; `NotAfter ≤ now + TTL`; active user; **leaf
  capabilities ⊆ the subject's live role capabilities**; fails closed while the role authority is
  degraded.
- Root is rebuilt on `ReloadRoles` under the paired atomic snapshot, so a leaf always matches the
  root that covers its snapshot.

**Status:** issued on login + verified; the middleware's capability decision still reads the
`RoleSet` (the swap to the verified leaf is next). **Root of trust:** today `AuthoritySecret`
(server secret) → next: org root held by a human/HSM, **root → operational key (server) → leaf**,
with the root public key from chain. See [ADR-0003](adr/0003-session-authority-and-chain-anchor.md).

## 6. The role tree (OpenZeppelin AccessManager semantics)

```mermaid
flowchart TB
  admin["admin (root)"] --> tl["team-lead"]
  tl --> viewer["viewer"]
  viewer --> intern["intern"]
  admin --> operator["operator"]
```

`RoleSet.CanManage(callerRole, targetRole)` (in trust) decides management:

- the caller must hold `admin(target)` **or an ancestor of it** — root manages everything;
- a holder never manages its own non-root role; unknown caller / empty target → false;
- `POST/PATCH/DELETE /api/users` and `PUT/DELETE /api/roles` gate on it (403 otherwise);
  reads keep `users:read`;
- a **non-root** caller may request only capabilities its own role holds (`*` covers
  everything, `ns:*` covers `ns:*` and its members); root is unrestricted. This applies to
  capability edits and to new child roles, so a zero-capability manager can create roles
  but cannot mint scope it does not hold.

So: `operator` (parent = admin) manages **nobody** — no self-promotion to root. Delegating =
creating a sub-role whose `admin` is your role (`admin → team-lead → viewer`).

**Transactions:** the handler's `CanManage` check is only a pre-check. Every user and role
mutation re-checks the caller inside its Store transaction: role-tree advisory lock →
`SELECT … FOR UPDATE` on the role rows → locked target user row → `CanManage` (and the
delegated-capability subset for role writes) → write + audit + `auth_version` bump. A
stale authorization snapshot therefore cannot commit a promotion takeover, and a queued
re-parent cannot overwrite a newer tree. A non-root user mutation waits at most a short
bounded time for the role-tree lock and fails closed (403) rather than assume stale
authority.

**Reload failure fails closed:** a committed role write whose live `ReloadRoles` fails
leaves the previous snapshot loaded but marks the authority degraded. `AllowsRoles` and
`Capabilities` deny until a later reload succeeds; a root admin can still repair roles
through the locked-row path. `CanManage` reports the last loaded snapshot and is never
authoritative for a write.

**Bootstrap = deployer (OZ `renounceRole`):** the boot admin from `RETARD_BOOTSTRAP_ADMIN` is
flagged `bootstrap`; the moment another root admin exists it is **signed away** (locked,
auth_version bumped, audit). Boot fails if the sole bootstrap is still armed; a bootstrap
account can never be re-activated; `POST /api/auth/renounce` lets a holder renounce its own role.
`trustauth init --bootstrap-admin` is a separate provisioning path: it creates a **final**
(`bootstrap=false`) root admin, so a following boot starts cleanly.

## 7. On-chain anchor (the trakt moat)

**DB = mutable registry (write model), not the trust root.** Roles, users, auth_version, events,
transactional invariants and the human workflow live in Postgres. What the DB cannot give — a root
the server cannot change, tamper-evidence, third-party verifiability — comes from the anchor and
the human-held root. On-chain roles from the get-go would buy those at the cost of an RPC per
check, gas per edit, public role metadata, no per-user keys (password login) and no resettable
dev/CI state. So: **DB registry + signed leaf credential + on-chain anchor** (hybrid).

```mermaid
flowchart LR
  off["off-chain: authorities + proofs<br/>(rotatable algorithms, no PII)"] --> root["Merkle root of the live authority set"]
  root --> chain["chain/commitment → on-chain anchor"]
  rev["revocation"] --> fail["next root excludes it → same transaction"]
```

Subjects are DIDs / public keys; no PII on chain. Provenance = `Parent` chain → root → anchor.
`chain/commitment`, `merkle`, `chain/eip712`, `chain/wallet` implement the EVM side.

## 8. Invariants you can rely on

- **Algorithm is resolved from the key**, never trusted from a token header; algorithm IDs are
  append-only; RS\* (PKCS#1 v1.5) verifies only — signing is disabled (`ErrSigningDisabled`).
- **Fail closed**: unknown role → deny; `WithRequireIdentity` + no resolver → fail;
  oversize/replay → reject; ECDSA low-S canonical; off-curve JWK rejected.
- **Instant revocation**: every `Verify` re-checks status; token `auth_version` re-checked per request.
- **Live role tree**: role/capability edits reload the middleware authority immediately; a failed reload denies capability authority until a later reload succeeds; tokens still carry no authority.
- **One rule, one owner**: the admin-tree rule is `RoleSet.CanManage` in trust; consumers call it.

## Open gaps (as of this page)

- Closed since the adversarial review: `/media/*` requires a short-lived signed URL (retard); public
  `/openapi.json`/`/docs` removed; login has a per-email in-memory lockout + `auth.login*` audit;
  role/capability edits are live; caller authority is reconciled on locked rows in-tx.
- Remaining: lockout is per-process (not shared across replicas); the embedded
  `httpauthadmin` role store (`Auth.AdminHandler`) is a store-level admin surface — mount it
  only behind an authorization gate.
- Authority chain: issued + verified (v0.8.8). Still to do (ADR-0003): enforce capability from
  the verified leaf; add the operational hop (root → operational → leaf) so the org root can be
  HSM/on-chain; anchor the role-set Merkle root via `commitment`/`chain/commitment`; multi-instance
  reload propagation.
