# Trust architecture

Trust is a single Go module. Protocol consumers depend inward on the cryptographic and proof packages.

```mermaid
flowchart TD
    Entry[cmd/attestation] --> Proof[Evidence, authority, and proof]
    Entry2[cmd/trustauth] --> Consumers
    Consumers[auth, chain, kms] --> Proof
    Consumers --> Crypto[Cryptographic primitives and identity]
    Proof --> Crypto
    Crypto --> Lib[Go standard library and pinned libraries]
```

## Cryptography and identity

| Package | Owner |
| --- | --- |
| `crypto/aead` | Encrypts and decrypts with authenticated symmetric ciphers. |
| `crypto/ecdsa` | Signs and verifies with P-256 and P-384. |
| `crypto/ed25519` | Generates Ed25519 keys and signs and verifies messages. |
| `crypto/envelope` | Wraps symmetric keys and runs the RFC 9180 X25519 HPKE suite. |
| `crypto/hash` | Provides SHA-2, SHA-3, Keccak, and BLAKE3 digests. |
| `crypto/hkdf` | Provides HKDF-SHA256 derivation. |
| `crypto/mlkem` | Binds all three FIPS 203 parameter sets to one CIRCL backend and uses 64-byte private-key seeds. |
| `crypto/mldsa` | Binds ML-DSA-44/65/87 (FIPS 204) to CIRCL and signs and verifies with 32-byte seeds. |
| `crypto/rand` | Generates cryptographically secure random bytes. |
| `crypto/rsa` | Signs and verifies RSA-PSS and PKCS#1 v1.5 signatures. |
| `crypto/secp256k1` | Signs, verifies, and recovers secp256k1 keys. |
| `crypto/slhdsa` | Binds FIPS 205 parameters and context to CIRCL’s SLH-DSA keys and signatures and checks restored key pairs. |
| `crypto/x25519` | Performs X25519 key agreement. |
| `identity/did` | Parses decentralized identifiers and defines resolver contracts. |
| `identity/didpkh` | Resolves and verifies blockchain account DIDs. |
| `identity/jwk` | Parses and serializes JWKs and verifies or signs JWS and COSE messages. |
| `identity/x509` | Parses X.509 certificates and verifies certificate paths. |
| `signature` | Dispatches signing and verification for registered JOSE and COSE algorithms. |

The post-quantum APIs operate on explicitly selected raw keys, messages, and ciphertexts. CIRCL provides one ML-KEM API across all three levels, including ML-KEM-512. Go's standard library exposes separate types for algorithms 768 and 1024. Using one backend keeps seed handling, key parsing, and ciphertext behavior uniform across the exposed levels.

## Evidence, authority, and proof

| Package | Owner |
| --- | --- |
| `attestation` | Issues and validates signed attestations, including EAT/CBOR representations. |
| `authority` | Defines authority records and proves key possession. |
| `canonical` | Canonicalizes JSON for stable hashing and signatures. |
| `claim` | Defines and validates claims. |
| `commitment` | Builds commitment objects and verifies proofs and consistency. |
| `delegation` | Verifies scoped transfers of authority. |
| `evidence` | Defines and validates evidence records and references. |
| `merkle` | Builds Merkle trees and verifies inclusion and consistency proofs. |
| `verification` | Binds verification inputs and composes evidence, signature, provenance, and commitment checks. |

## Protocol consumers

| Package | Owner |
| --- | --- |
| `auth/claims` | Signs and verifies JWT claims and enforces claim policies. |
| `auth/httpauth` | Extracts Bearer tokens, signs/verifies local EdDSA dev JWTs, and wraps HTTP methods with role policy middleware. |
| `auth/httpauthadmin` | Serves the embeddable roles × capabilities admin UI over a consumer-supplied Store. |
| `auth/users` | Owns the session plane: Postgres schema + sqlc store, login/lockout/audit, DevSigner JWT, RoleSet admin tree, root→leaf Authority chain, Huma auth/roles/users ops, bootstrap sign-away + renounce. |
| `auth/oauth` | Handles authorization-code token exchange, PKCE, and token issuance. |
| `auth/password` | Hashes and verifies passwords. |
| `auth/session` | Manages session lifecycle and cookies. |
| `auth/token` | Generates opaque tokens and hashes them for storage. |
| `auth/webauthn` | Verifies WebAuthn passkey registration and assertion responses. |
| `chain/abi` | Encodes and decodes Ethereum ABI arguments and calls. |
| `chain/broadcast` | Estimates fees and submits prepared transactions. |
| `chain/commitment` | Publishes commitments and verifies chain anchors. |
| `chain/eip712` | Hashes EIP-712 typed data. |
| `chain/ethereum` | Handles Ethereum addresses and checksum formatting. |
| `chain/rlp` | Encodes and decodes Ethereum RLP. |
| `chain/rpc` | Implements the Ethereum JSON-RPC client. |
| `chain/wallet` | Manages EVM keys and signs and validates transactions. |
| `kms` | Adapts remote signing and normalizes and recovers public keys. |
| `kms/der` | Decodes DER signatures and normalizes signature encodings. |

## Entrypoints and checks

| Package | Owner |
| --- | --- |
| `cmd/attestation` | Exposes the attestation command-line entrypoint. |
| `cmd/trustauth` | `trustauth init --dsn …` lays out / migrates the auth schema and can provision the first root admin. |
| `e2e` | Exercises the cross-package trust lifecycle. |
| Module root, `auth`, and `chain` | Enforce dependency boundaries through isolation tests. |
