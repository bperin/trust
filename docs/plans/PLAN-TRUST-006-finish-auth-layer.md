# PLAN-TRUST-006: Finish the auth layer — key hierarchy, passkeys, ML-DSA wire, X.509 bridge, dashboard

**Version:** 1 (2026-12-25) · **Repo:** `/Users/brian/code/trust` (`dev@62ec12e`, `v0.7.0` shipped) · **Authority:** Brian 2026-12-25 ("pull forward what isn't finished … architecture well documented … dashboard to see roles/scopes")

## Outcome

Close the remaining gaps between shipped `trust@v0.7.0` and the "first" the auth layer must deliver before `retard`/`trakt` wire it: a **parent-child key hierarchy** (gapped org root → operational key → agent keys), **passkeys**, the **ML-DSA wire follow-ons** (DID binder + JWS/COSE), the **X.509→authority bridge**, and the **architecture wiki + dashboard** docs.

## Decisions

- Parent-child keys are a separate **authority plane**, not tied to login/signup: org root (gapped) → operational → agent keys, each a scoped `Authority` signed by its parent; instant revoke.
- Crypto-agility stays: per-proof `Algorithm`+`KeyID`, append-only IDs.
- The dashboard is the existing stateless `auth/httpauthadmin` (consumer-supplied `Store`); no new UI framework.

## Work

- [x] **T1 — Parent-child key hierarchy** — `9ccc04f`: `delegation.DeriveSigned` / `Chain` (root→leaf) / `Rotate` + `Chain.Rotate`; `verification/key_hierarchy_test.go` (three-level chain verifies via `Engine.Verify`, rotation, revoked hop, wrong signer).
- [x] **T2 — ML-DSA wire follow-ons** — `89aac5b` (DID binder accepts AKP `kty=7`; ML-DSA chains verify end-to-end with `WithRequireIdentity`) + `f306013` (ML-DSA JWS + COSE sign/verify, custom adapter).
- [x] **T3 — X.509→authority bridge** — `12a074f`: `CheckX509Binding` (CheckID 15, `x509_binding`), `Inputs.X509` identity (VerifyPath + leaf key ↔ root hop key + SAN = root Subject), `WithRequireIdentity` satisfied by DID or X.509.
- [x] **T4 — Passkeys (WebAuthn)** — `auth/webauthn`: `RelyingParty`/`Credential`/`RegistrationResponse`/`AssertionResponse`, `NewChallenge`, `VerifyRegistration` (CBOR attestation, COSE ES256/EdDSA key), `VerifyAssertion` (signature over authData ‖ SHA-256(clientDataJSON), sign-count rollback).
- **T5 — Docs site (MkDocs Material) + dashboard docs** — `docs/WIKI.md` + `mkdocs.yml` (MkDocs Material 9.8.3; `make docs` / `make docs-serve`; strict build passes → `site/`). Generated site replaces the hand-maintained wiki; `docs/index.md` is the landing page. **Done 2026-12-25.**

## Reuse-before-write

- Present: `authority`, `delegation`, `verification` (14 checks), `signature` (ML-DSA, RS* verify-only), `identity/{jwk,x509,did}`, `httpauth`, `httpauthadmin`, `kms` RemoteSigner, `crypto/{mldsa,slhdsa,mlkem,...}`.
- Gap: T1–T4 above. Decision: **extend existing owners**; no new package except `auth/webauthn` (planned capability).

## ADHD / evidence

Settled by PLAN-TRUST-003 (ADHD 2026-12-25: F3 verdict / F1 oracle / F5 bridge) and PLAN-TRUST-005 (ADHD 2026-12-25: RS* verify-only + ML-DSA). No new decision needs a fresh pass.
