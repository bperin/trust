# ADR-0002: agent access control — signed authorities, live revocation, human delegation

**Status:** Accepted · **Date:** 2026-12-25 · **Decider:** Brian

## Context

The product (see `retard/spec/01-product.md`) is an AI vertical-drama studio. Its actors are already an authority model: **Operator** (sets spend ceiling, source authorization, release policy), **research/production workers** (execute only their assigned task, return evidence), **independent evaluator** (checks against frozen criteria), **viewer** (read-only). Its invariants — *no recursive spending*, *spend ceiling*, *source authorization*, *keep holdouts private* — are scope rules.

The business moat is AI production + agents replacing $150–250K live-action crews; that only works if a rogue or taken-over agent can be **stopped instantly**, not after an OAuth cache window.

## Decisions

1. **No bearer tokens for agents.** Agents act under **signed, scoped, short-lived `Authority`** grants (capability + `Scope` + `Validity` + `DelegationConstraints`), not OAuth credentials. Every action re-presents the authority chain.

2. **Live revocation — no cache window.** The verifier checks `StatusRevoked`/`StatusSuperseded` against the *current* revocation state on **every action**. Revoke = publish revocation → the very next action fails. This is the emergency cutoff and the direct answer to Google's ~15-min credential window.

3. **Multi-level human→human→agent delegation.** Operator (root) → decision-makers → workers/agents, each hop a bounded, revocable `delegation.Derive`. `VerifySubset` enforces no-escalation (a worker cannot hand out more than it holds); `MaxDepth` enforces *no recursive spending*.

4. **Crypto-agility + on-chain signed-attestation registry.** Each authority proof carries its own `Algorithm` + `KeyID`, so algorithms rotate (Ed25519 → SLH-DSA) and re-publish without rebuilding; old proofs stay verifiable. The on-chain anchor is an EAS-style registry of signed claims (attester → subject `DID`/`pubkey` : scope), **no PII**, with a **secp256k1 identity signature** (native `ecrecover`) while the rotatable capability proof stays off-chain as a content-hash reference.

## Mapping to the product

| Product concept | trust primitive |
| --- | --- |
| Operator | root `Authority` (self-asserted) |
| source authorization | `Scope.Resources` |
| spend ceiling | `Scope.Monetary` / `Scope.Quantity` |
| no recursive spending | `DelegationConstraints.MaxDepth` |
| worker "assigned task only" | `Capabilities` subset (`VerifySubset`) |
| keep holdouts private | `Scope` narrowing + blinded outcomes |
| independent evaluator | `verification` pipeline against frozen criteria |
| viewer (read-only) | public role, no capabilities |

## Consequences

- trust owns the mechanism (authority/delegation/verification/merkle/commitment, algorithm registry, revocation). The consumer owns the registry contract, the re-publication/rotation workflow, the capability/claim vocabulary (`purchase`, `source`, spend units), and the live revocation source.
- No OAuth token issuance for agents; no cached authorization window.
- On-chain records identify subjects by `DID`/public-key only — never PII.
