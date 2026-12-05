# Trust state

## 2026-12-05

- Trust retired the standalone ML-DSA package, vectors, and examples. Category-5 SLH-DSA is the signing direction for long-lived artifacts. ML-KEM provides key establishment. The [algorithm catalog](ALGORITHMS.md), [architecture map](docs/ARCHITECTURE.md), and [usage examples](README.md#nist-post-quantum-cryptography) describe the available primitives.
- SLH-DSA private-key restoration regenerates the public root with pinned CIRCL v1.6.5 and rejects inconsistent key pairs. The raw encoding is preserved. The regression test reproduced five accepted malformed or mislabeled keys at the base, then passed after the fix. Round trips cover all four category-5 variants and ACVP vectors cover all twelve parameter sets.
- Base commit `aff0d3ac712ae847a336a105cfbd05d7c9e70be5`. The coordinator was the sole writer in `/Users/brian/code/trust`. Independent design and source reviewers accepted the change and released their packets. The source reviewer accepted archived tree `0395a366efacbc41dfeac8d7eac401241d815cc0`. This checkpoint is the only addition to that tree. Pre-existing agent tooling and configuration edits are separate.
- On Go 1.27.4 the pinned source passed build, vet, formatting, tidy diff, focused primitive tests, and SLH-DSA complexity lint. Govulncheck found zero package or symbol vulnerabilities. The unused OpenPGP package in `x/crypto` remains a module-only finding (GO-2026-5932). The review helper `scripts/pre-review.sh` is absent in this checkout.
- GitHub Actions CI is active. Build, vet, the Linux race suite, and the vulnerability scan are tracked in [CI on dev](https://github.com/bperin/trust/actions/workflows/ci.yml?query=branch%3Adev). Trakt integration is the next separate change.
