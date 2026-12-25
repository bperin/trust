# ADR-0001: trust ↔ consumer ownership boundary

**Status:** Accepted · **Date:** 2026-12-25 · **Decider:** Brian

## Decision

trust owns **generic, reusable, offline-verifiable mechanism**. Consumers (Trakt, `retard`, others) own **product vocabulary and chain/contract policy**. The line is *what* vs *how*: trust says how to sign, delegate, verify, anchor; the consumer says what a capability or claim *means* and which chain/contract carries it.

## Ownership table

| Owned by **trust** (generic mechanism) | Owned by **consumer** (product policy) |
| --- | --- |
| `crypto/*` (hash, aead, hkdf, ed25519, ecdsa, secp256k1, rsa, x25519, mlkem, slhdsa, rand) | claim schemas (e.g. `product.attest`, brand/SKU/price) |
| `signature` (algorithm registry, sign/verify dispatch) | capability namespaces + their semantics |
| `identity/*` (did, didpkh, jwk, x509) | contract addresses, ABIs, anchor semantics |
| `merkle` (tree, inclusion proofs) | gas sponsorship, batching cadence |
| `commitment` (commitment objects, consistency) | publishing workflow, event/index backfill |
| `authority`, `delegation`, `attestation`, `verification`, `evidence`, `claim`, `proof`, `canonical` | membership/billing eligibility, tenancy |
| `auth/*` (claims, oauth, session, token, password, httpauth) | which identity provider / directory |
| `chain/*` (wallet, ethereum, eip712, rlp, abi, rpc, broadcast, commitment) | which chain, which contract, fee policy |
| `kms` (remote-signing mechanics, DER/SPKI parsing) | cloud KMS credentials/key lifecycle |

## Rules

- A composite moves to trust only when a **second unrelated consumer** can use it without importing Trakt vocabulary — `retard` already reuses `authority`/`delegation`/`verification`, so those stay.
- The composites (`authority`, `delegation`, `attestation`, `verification`, `evidence`, `proof`) **do not move to Trakt**. They are the emergency-cutoff substrate for agentic commerce and are multi-consumer.
- On-chain anchoring splits the same way: trust verifies the **proof** (Merkle inclusion, commitment consistency, EVM signature) offline; the consumer owns the **anchor** (contract, chain, gas).
- Released consumers build against an immutable tag (`github.com/bperin/trust@vX.Y.Z`) — no local `replace` directives.

## Consequences

- Breaking delegation semantics (self-signed → grantor-signed, `v0.6.0`) ship as a deliberate version boundary.
- New consumer vocabulary lands in the consumer repo (`trakt2-crypto`, `retard/internal/*`), never in trust.
