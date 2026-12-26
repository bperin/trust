# Trust plan index

Planning-only. Order is oldest-ready first; a plan grants no implementation authority.

## Done (shipped)

1. [PLAN-TRUST-001 — Role→Authority compiler](PLAN-TRUST-001-role-authority-compiler.md) — **Done** (`fc92e6a`, shipped `v0.6.0`; RoleSet later → OpenZeppelin admin tree).
2. [PLAN-TRUST-002 — Embeddable `httpauthadmin` module](PLAN-TRUST-002-httpauth-admin.md) — **Done** (`a851664`, shipped `v0.6.2`).
3. [PLAN-TRUST-003 — Unify the security layer (claims · proofs · attestations · authority · commitment)](PLAN-TRUST-003-security-layer.md) — T1 single-use **done** (`3583692`); **T2 passkeys + T3 key hierarchy → PLAN-TRUST-006**.
4. [PLAN-TRUST-004 — Harden + pentest anti-spoof (signature) and identity (DID/key-binding)](PLAN-TRUST-004-antispook-identity-pentest.md) — T1/T2/T3 **done** (`570399c`, `1f50e3d`); **T4 X.509 bridge → PLAN-TRUST-006**.
5. [PLAN-TRUST-005 — Prune weak signatures (RS* verify-only) + add ML-DSA (Dilithium)](PLAN-TRUST-005-signature-prune-mldsa.md) — **Done** (`c565402`, `d31dd02`, `43eba27`, shipped `v0.7.0`); **wire follow-ons → PLAN-TRUST-006**.

## Next (ready)

6. [PLAN-TRUST-006 — Finish the auth layer: key hierarchy, passkeys, ML-DSA wire, X.509 bridge, dashboard docs](PLAN-TRUST-006-finish-auth-layer.md) — **Done** (`9ccc04f`, `89aac5b`, `f306013`, `12a074f`, `db05121`, `b6ba9af`, shipped `v0.8.0`).
7. [PLAN-TRUST-007 — Authority plane integration: enforce from the leaf, operational hop, on-chain anchor](PLAN-TRUST-007-authority-plane-integration.md) — **Ready** (ADR-0003).

Architecture overview: [HOW_IT_WORKS](../HOW_IT_WORKS.md) · [WIKI](../WIKI.md) · [INTEGRATION](../INTEGRATION.md) · decisions: [ADR-0001](../adr/0001-ownership-boundary.md), [ADR-0002](../adr/0002-agent-access-control.md), [ADR-0003](../adr/0003-session-authority-and-chain-anchor.md).
