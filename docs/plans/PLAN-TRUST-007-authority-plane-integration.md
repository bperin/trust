# PLAN-TRUST-007: Authority plane integration — enforce from the leaf, operational hop, on-chain anchor

**Version:** 1 (2026-12-26) · **Repo:** `/Users/brian/code/trust` (`dev`, v0.8.8) · **Authority:** [ADR-0003](../adr/0003-session-authority-and-chain-anchor.md) (Brian 2026-12-26)

## Outcome

Complete ADR-0003: capability decisions come from the **verified authority leaf**; the org root is a
human/HSM (or on-chain) key with an **operational hop** (`root → operational → leaf`); the role-set
**Merkle root is anchored** on-chain.

## Constraints

- The DB stays the mutable registry; the role admin tree stays the management authority (`CanManage`).
- Fail closed; transactional authorization (locked-row re-checks) and the adversarial test suite must not regress.
- A leaf's capabilities never exceed the subject's live role capabilities (`VerifyAuthority`).

## Work

- **T1 — Enforce capabilities from the verified authority leaf.** Middleware capability decision reads
  the verified leaf's capabilities instead of the `RoleSet` (the `RoleSet` stays for live
  re-validation and `CanManage`). Done when: a request is allowed iff its leaf grants the scope;
  no-leaf/expired/forged leaf → 401/403; role change → old leaf fails → 403; scope subset preserved.
- **T2 — Operational hop.** `org root (HSM / on-chain pubkey) → operational key (server) →
  leaf`. Root public key configurable (not derived from a server secret); rotate/revoke the
  operational key. Done when the leaf chain carries two hops and `VerifyAuthority` verifies both;
  root key can be supplied without the server holding it.
- **T3 — Anchor the role-set root.** After role changes: `commitment.Build(authority objects)` →
  Merkle root → `chain/commitment` publish; expose `VerifyAnchored(authority)` (inclusion proof
  against the anchored root). Done when a role edit produces a new anchored root and an
  authority's inclusion verifies offline.
- **T4 — Multi-instance.** Role reload propagation (`LISTEN/NOTIFY` or a TTL re-read) and a
  shared lockout store; today both are per-process.

## Reuse-before-write

- Present: `authority`/`delegation`/`commitment`/`merkle`/`chain/commitment`; `auth/users` session
  authority chain (`AuthorityChain`, `VerifyAuthority`, root key); `httpauth.RoleAuthority`.
- Gap: leaf-based decision (T1), operational hop (T2), anchor wiring (T3), cross-instance reload (T4).
