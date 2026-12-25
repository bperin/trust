# PLAN-TRUST-005: prune weak signatures (RS* verify-only) + add ML-DSA (Dilithium)

**Version:** 1 (2026-12-25) · **Repo:** `/Users/brian/code/trust` (`dev@24207f3`) · **Authority:** Brian 2026-12-25 ("dump old antiquated sig algos we know are weak; extend for post-quantum")

## Outcome

Stop *signing* with RSA-PKCS1 v1.5 (RS256/384/512 — Bleichenbacher/padding-oracle class), keep it **verify-only** for inbound OIDC/JWT and old-proof interop, and wire **ML-DSA (Dilithium, FIPS 204)** into the `signature` dispatch as the primary post-quantum signer — all without renumbering the on-wire algorithm IDs.

## Decisions (locked)

- **RS\* → verify-only.** `canSign=false` for RS256/384/512; `Verify` still accepts them (OIDC RS256 is inbound; old `authority`/`attestation` proofs must stay verifiable). Signing with a `*rsa.PKCS1PrivateKey` is rejected at signer construction, not just at dispatch.
- **Append-only constants.** `signature.Algorithm` uses explicit integer values (no `iota` renumbering); dropping/adding never shifts existing values, because `Proof.Algorithm` is JSON-encoded on the wire.
- **Add ML-DSA** (`Dilithium-44/65/87`) via a new `crypto/mldsa` package over `cloudflare/circl` `sign/mldsa` (circl v1.6.5 already in go.mod). ML-DSA-65 is the default signer.
- **Defer SLH-DSA** registry entry — no stable JOSE/COSE IDs yet ([draft-ietf-cose-sphincs-plus-13](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/) is category-1 only); `crypto/slhdsa` stays standalone.

## Reuse-before-write

- Present: `signature` registry + per-algo files + `signer.go`, `crypto/rsa` (PKCS1+PSS), `crypto/slhdsa`/`crypto/mlkem`, `identity/jwk` (JWS/COSE over jwx/go-cose), `identity/x509`, `auth/claims`.
- Gap: PKCS1 signing enabled; no ML-DSA; SLH-DSA unwired. Decision: **extend** `signature` + add `crypto/mldsa`; **reuse** circl's `sign/mldsa`.
- Net shape: `signature` (+`canSign` flag, explicit consts, mldsa dispatch), `crypto/mldsa` (+1 package), `identity/jwk` (AKP `kty=7` JWS/COSE + x509 OID), tests.

## Work

- **T1 — Append-only constants + `canSign` + RS\* verify-only.**
  - Owned: `signature/algorithm.go`, `signature/registry.go`, `signature/signer.go`, `crypto/rsa`, tests.
  - Contract: convert `Algorithm` consts to explicit ints; add a `canSign(alg) bool` (or per-entry flag); `AlgorithmForPrivateKey(*rsa.PKCS1PrivateKey)` → RS\* but `NewLocalSigner`/`signer` reject it (verify-only). All existing EdDSA/ES\*/PS\* remain sign+verify.
  - Done when: `go test -race ./...` green; a new test proves PKCS1 private key cannot construct a signer, but an RS256 proof still verifies.

- **T2 — `crypto/mldsa` + registry + wire.**
  - Owned: `crypto/mldsa/`, `signature/mldsa.go`, `identity/jwk/{jwk,jws,cose}.go`, `identity/x509`, tests.
  - Contract: `crypto/mldsa` (Dilithium-44/65/87 keygen/sign/verify over circl), `signature` dispatch + JOSE/COSE algorithm IDs (ML-DSA has stable COSE/JOSE assignments), `identity/jwk` AKP `kty=7` + `pub`/32-byte-seed `priv`, x509 OID for ML-DSA. ML-DSA-65 default.
  - Done when: `crypto/mldsa` + registry + JWS/COSE round-trip tests pass; a Dilithium-signed `authority.Authority` verifies end-to-end.

- **T3 — Robust tests.** Fuzz ML-DSA key/parse paths + property tests (sign/verify round-trip, tamper rejection) alongside the existing `make fuzz`/`make property` targets.

## ADHD receipt

Worker `deepseek-account/deepseek-flash`, 2026-12-25. Frames: regulator hard-cut, verify-only quarantine, capability registry (`canSign`), minimal PQC (ML-DSA-44/65/87 + SLH-DSA-128s), standards-only (RFC 9964 ML-DSA), default-shift, wild delete-sign-dispatch. Traps: `iota` renumbering breaks wire proofs; RS256 is inbound OIDC; SLH-DSA has no stable COSE IDs; jwx/go-cose lack ML-DSA (need AKP kty 7 + custom JWS/COSE/x509 OID); PKCS1-sign must be rejected at signer construction. **Decision: RS\* verify-only + `canSign` + ML-DSA-first, defer SLH-DSA.**
