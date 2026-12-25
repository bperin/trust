# PLAN-TRUST-003: unify the security layer (claims · proofs · attestations · authority · commitment)

**Version:** 1 (2026-12-25) · **Repo:** `/Users/brian/code/trust` (`dev@05d85e8`) · **Authority:** Brian 2026-12-25 ("review trakt.ai, tie claims/proofs/attestations/blockchain primitives into the security model; build this layer right, then access control")

## Outcome

Tie trust's existing primitives — `claim`, `attestation`, `evidence`, `proof`, `authority`, `delegation`, `verification`, `merkle`, `commitment`, `chain`, `kms` — into one coherent, reusable security model matching the `trakt.ai` "agentic commerce" design, by closing three gaps: **single-use nonce**, **WebAuthn/passkeys**, and the **key-hierarchy ceremony** (gapped org root → operational key → agent keys).

## The model (decisions, locked)

- **No sessions/tokens.** An actor presents a static signed `Authority` ("I am X, allowed to do Y") checked against the current registry/commitment. Revocation is `StatusRevoked`/`Superseded` checked at **every action** — no cache window.
- **Key hierarchy.** Hardware-gapped **org root key** (`kms` RemoteSigner) → **operational key** (touches code) → **agent keys**. Rotation via `KeyVersions`.
- **Scoped revocation.** An operator may revoke an agent only *within its own delegation scope*.
- **Claims carry the constraints.** Spend ceiling, amount, destination, and **single-use** live as `claim.Claim` over an `attestation`; "the approval is unused" is enforced.
- **On-chain commitment + in-transaction revocation** (Trakt's "pull the plug") stays consumer-level (contract); trust supplies `merkle`/`commitment`/`chain`.

## Reuse-before-write (gaps)

- Present: `authority`, `delegation`, `attestation`, `claim`, `evidence`, `proof`, `verification` (structural/signature/authorization/proof/chain-link/root/temporal/revocation/identity/key-binding/evidence/provenance/commitment), `merkle`, `commitment`, `chain/*`, `kms` RemoteSigner, `crypto/{mlkem,aead,hash,ed25519,secp256k1,ecdsa,rsa,slhdsa}`.
- Gaps (build): **single-use nonce** (no replay guard), **WebAuthn/passkey** (PRODUCT.md lists it "planned, not shipped"), **key-hierarchy ceremony** (thin helper).

## Work

- **T1 — Single-use nonce on attestations.** Add a nonce (from `crypto/rand`) to `attestation` + a `verification` check that a presented nonce/attestation ID has not been spent (consumer-supplied spent-set, stateless). Done when: a replayed attestation is rejected, a fresh one passes, race-tested.
- **T2 — WebAuthn/passkey.** Add `auth/webauthn` challenge-response (registration + authentication) over the `signature`/`identity` primitives, matching trust's planned-capability list. Done when: register/authenticate round-trip + negative tests pass.
- **T3 — Key-hierarchy ceremony.** Add a helper that derives/binds the org-root → operational → agent key chain via `kms` + `authority` delegation + `KeyVersions`. Done when: a gapped root authorizes an operational key that grants an agent, with rotation + revocation tested.
- **T4 — Unified model doc.** Extend `docs/adr/0002` (or a new ADR) with the full mapping table and the no-session/live-revocation/key-hierarchy/claim-constraints model.

## ADHD receipt

Single delegated planning pass on the trust access-control model (2026-12-25) → F1 compiler + F5 admin module; superseded 2026-12-25 by the `trakt.ai` model review (org key → agents, live in-transaction revocation, single-use, passkeys). Gaps above derived from that review.
