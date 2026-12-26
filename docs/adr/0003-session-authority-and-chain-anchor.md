# ADR-0003: Session authority chain — DB registry, signed leaf, on-chain anchor

**Status:** Accepted · **Date:** 2026-12-26 · **Decider:** Brian
**Amends:** ADR-0001 (the auth/session layer now lives in trust as `auth/users` + `cmd/trustauth`).

## Context

After the roles-first rework (`RoleSet.CanManage` admin tree, transactional authorization) the
session path was still a **Bearer JWT + role string + RoleSet capability check**. The
`authority.Authority` / `delegation` / `verification` model — signed scope/validity/capability
chains — existed in trust but was **not used by the HTTP path**. Two authority models coexisted:
a role in Postgres and a signed authority chain that nobody called.

Separately, the **root of trust was the server**: `RETARD_JWT_SECRET`/`AuthoritySecret` derived the
org key, so a compromised server (or DB) could mint any authority. The moat ("humans decide what
agents can do") requires the root to live somewhere the server cannot silently change: a
human-held key / on-chain root.

## Decision

1. **Session = identity envelope + signed authority chain.**
   Login (and `POST /api/auth/authority`) mints an `AuthorityChain{Root, Leaf}`:
   - **Root** (`org:root`): org root key (Ed25519 derived from `AuthConfig.AuthoritySecret` via
     HKDF; fallback: from the JWT secret with distinct info; ephemeral if neither), capabilities =
     union of role capabilities + `trust:delegate`, validity 10y, `MaxDepth 3`, signed by the root
     key (`Proof.KeyID = "org-root"`).
   - **Leaf**: `delegation.DeriveSigned(root, {Subject: user.ID, Capabilities: role caps,
     Validity: now→token expiry, MaxDepth: 0}, rootSigner, "org-root")` — `Parent` = hash(root),
     signed by the root key.
   - `Auth.VerifyAuthority(ctx, chain, subject, now)` validates: `authority.Validate` on both,
     both proofs against the root public key, `leaf.Parent == hash(root)`,
     `delegation.VerifySubset`, subject bind, active status, validity windows, `NotAfter ≤ now+TTL`,
     active user, **leaf capabilities ⊆ the subject's live role capabilities** (RoleSet wildcard
     semantics), and fails closed while the role authority is degraded.
2. **The DB is the mutable registry (write model), not the trust root.**
   It keeps `roles` (admin tree + capabilities), `users` (email, password hash, role,
   `auth_version`, status, `bootstrap`), `user_events`, and the migration ledgers. It is where
   transactional invariants live (single root, acyclic tree, last-admin, capability-subset,
   `CanManage` re-checked on locked rows), and where the human workflow lives (login, bootstrap,
   admin UI). It is cheap, private, and resettable.
3. **The authority chain is the request-time credential.** It is issued from the DB role at
   login and verified locally (no DB/chain read for the capability decision). Only a hash/row
   checks `auth_version` on each request.
4. **Enforcement reads the verified leaf** (next step): a request is allowed because its signed
   authority leaf grants the capability, not merely because a DB row says so.
5. **Trust root moves off the server.** Target chain: **human-held org root (HSM / Safe) →
   operational key (server) → user leaf**. Today the root is `AuthoritySecret`-derived; the
   operational hop and an on-chain/RPC-resolved root public key are the next step.
6. **Anchor the role set on-chain.** After role changes, `commitment.Build` over the authority
   objects → Merkle root → `chain/commitment` publish. Anyone can verify "this authority is in
   the anchored set" without trusting the DB. Revocation = `auth_version` bump (instant,
   in-process) + a new anchored root; the root can revoke the operational key on-chain.

## Why not on-chain roles from the get-go

| DB registry gives | On-chain roles cost |
| --- | --- |
| request-time decisions from the signed leaf (no chain RPC per call) | every check is an RPC / tx |
| transactional invariants with row locks (single root, last-admin, capability subset) | contract complexity; one tx per attempt |
| privacy: role names, capability matrix, assignments stay private; only the Merkle root is public | most of it becomes public metadata |
| free, instant role edits (live reload) | gas, latency, immutability of mistakes |
| per-test ephemeral DBs; bootstrap/reset | chain state cannot be reset |
| password accounts with no per-user keys | every user would need a key/address |

On-chain buys the things the DB cannot: **the root of trust**, **tamper-evidence**, and
**cross-party verifiability**. So: DB = write model, chain = anchor + root, signed leaf =
credential. Hybrid, not all-on-chain.

## Alternatives considered

- **DB-only roles** (status quo before): rejected — root of trust = server secret; the authority
  chain stays decorative.
- **All roles on-chain**: rejected — latency/cost/privacy, no user keys, dev/test resettability.
- **Stateless JWT only** (no authority chain): rejected — the "moat" claim would be a role string.
- **Anchor every role row on-chain individually**: rejected — Merkle root + inclusion proofs is
  the existing `merkle`/`commitment` machinery and needs one anchor per state change.

## Consequences

- `trust` now ships a DB/HTTP session layer (`auth/users`, `cmd/trustauth`) — it is no longer a
  pure crypto library; a crypto-only consumer inherits `pgx`/`huma`. Acceptable for now; split
  into a module if a consumer needs the crypto surface alone.
- **Multi-instance**: `ReloadRoles` is per-process; login lockout is in-memory. Role edits,
  lockouts, and the degraded flag do not propagate across replicas without a broadcast (e.g.
  Postgres `LISTEN/NOTIFY`) or a TTL re-read.
- Root key material is a config secret until the operational-hop/HSM work; treat it as such.
- The authority leaf only carries capabilities that exist as `ns:name` strings; unshaped capability
  strings are omitted from the authority (RoleSet still governs them).

## Status / roadmap

- **Done (v0.8.8)**: chain minted on login + `POST /api/auth/authority`; `VerifyAuthority`;
  root rebuilt on role reload; 12 chain tests; `trustauth init` schema/ledger; roles-first
  authorization; live role tree; login lockout + audit; signed media; no public schema/docs.
- **Next**: (a) capability enforcement from the verified leaf; (b) operational hop — root key as
  a configurable on-chain/HSM public key; (c) anchor the role-tree commitment via
  `commitment`/`chain/commitment` + an "is this authority anchored" check.
- **Later**: multi-instance reload propagation; per-user keys/passkeys; KMS-backed signing.
