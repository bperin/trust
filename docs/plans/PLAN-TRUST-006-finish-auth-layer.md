# PLAN-TRUST-006: Finish the auth layer — key hierarchy, passkeys, ML-DSA wire, X.509 bridge, dashboard

**Version:** 1 (2026-12-25) · **Repo:** `/Users/brian/code/trust` (`dev@62ec12e`, `v0.7.0` shipped) · **Authority:** Brian 2026-12-25 ("pull forward what isn't finished … architecture well documented … dashboard to see roles/scopes")

## Outcome

Close the remaining gaps between shipped `trust@v0.7.0` and the "first" the auth layer must deliver before `retard`/`trakt` wire it: a **parent-child key hierarchy** (gapped org root → operational key → agent keys), **passkeys**, the **ML-DSA wire follow-ons** (DID binder + JWS/COSE), the **X.509→authority bridge**, and the **architecture wiki + dashboard** docs.

## Decisions

- Parent-child keys are a separate **authority plane**, not tied to login/signup: org root (gapped) → operational → agent keys, each a scoped `Authority` signed by its parent; instant revoke.
- Crypto-agility stays: per-proof `Algorithm`+`KeyID`, append-only IDs.
- The dashboard is the existing stateless `auth/httpauthadmin` (consumer-supplied `Store`); no new UI framework.

## Work

- **T1 — Parent-child key hierarchy** (from PLAN-TRUST-003 T3). Owned `authority/` + `delegation/` + `kms/`. Org root → operational key → agent key: `Derive` a depth-limited chain, rotate the root, revoke a parent → child rejected. Done when race tests cover a three-level chain + rotation + revoked-parent rejection.
- **T2 — ML-DSA wire follow-ons** (from PLAN-TRUST-005). Owned `verification/binder_algorithm.go`, `identity/did/`, `identity/jwk/`. DID binder accepts AKP (`kty=7`) + a DID verification method for ML-DSA; JWS/COSE ML-DSA sign/verify (custom — jwx/go-cose lack it). Done when an ML-DSA-signed authority chain verifies end-to-end through `Engine.Verify` with `WithRequireIdentity`.
- **T3 — X.509→authority bridge** (from PLAN-TRUST-004 T4). Owned `verification/`. Tie leaf X.509 key/EKU/SAN to `Authority.Subject`/`Proof.KeyID`. Done when a cert-bearing authority verifies and a mismatched cert is rejected.
- **T4 — Passkeys (WebAuthn)** (from PLAN-TRUST-003 T2). Owned `auth/webauthn/`. Challenge-response registration + authentication. Done when round-trip + negative tests pass.
- **T5 — Docs site (MkDocs Material) + dashboard docs** — `docs/WIKI.md` + `mkdocs.yml` (MkDocs Material 9.8.3; `make docs` / `make docs-serve`; strict build passes → `site/`). Generated site replaces the hand-maintained wiki; `docs/index.md` is the landing page. **Done 2026-12-25.**

## Reuse-before-write

- Present: `authority`, `delegation`, `verification` (14 checks), `signature` (ML-DSA, RS* verify-only), `identity/{jwk,x509,did}`, `httpauth`, `httpauthadmin`, `kms` RemoteSigner, `crypto/{mldsa,slhdsa,mlkem,...}`.
- Gap: T1–T4 above. Decision: **extend existing owners**; no new package except `auth/webauthn` (planned capability).

## ADHD / evidence

Settled by PLAN-TRUST-003 (ADHD 2026-12-25: F3 verdict / F1 oracle / F5 bridge) and PLAN-TRUST-005 (ADHD 2026-12-25: RS* verify-only + ML-DSA). No new decision needs a fresh pass.
