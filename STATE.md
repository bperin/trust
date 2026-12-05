# Trust state

## 2026-12-05

- The `dev` batch adds raw ML-KEM, ML-DSA, and SLH-DSA APIs for NIST FIPS 203, 204, and 205. The [algorithm registry](ALGORITHMS.md), [architecture map](docs/ARCHITECTURE.md), and [vector sources](crypto/PQC-TEST-VECTORS.md) document the scope.
- Base commit `4a3a5e14dcec63def56e18171420e08ef2ab413b`. The coordinator was the sole writer in `/Users/brian/code/trust`. Independent design and source reviewers completed their packets. Source review accepted archived tree `bd46ebdf1217d7fd705ae5ebc3f5d05a5aff83bc`. This checkpoint is the only addition to that reviewed tree.
- Go 1.27.4 passed build, vet, the full race suite, formatting, and the tidy diff on macOS. The new packages also passed on Go 1.27.1. Complexity checks found zero new findings against the 143-finding baseline. The 57 selected NIST and Wycheproof cases cover each exposed parameter set, including exact fallback secrets for modified ML-KEM ciphertexts.
- Govulncheck on Go 1.27.4 found zero package or symbol vulnerabilities on macOS and Linux amd64. The unused OpenPGP package in `x/crypto` is a module-only finding (GO-2026-5932). Go 1.27.3 reports GO-2026-6859, which Go 1.27.4 fixes. The checkout lacks `scripts/pre-review.sh`. The global skill check stops at the unavailable `go-systems-programmer` skill.
- On emulated Linux amd64, formatting, vet, build, and the three new packages passed. The unrestricted race suite failed in the existing AEAD and RPC tests. The base commit reproduced the XChaCha20 failure, which cleared with AVX2 disabled and matches [Go issue 79205](https://github.com/golang/go/issues/79205). The RPC test passed on a focused retry.
- Crypto commit `9d6ce4f7ed5b0447c63f63be0559ec648a763876` reached `origin/dev`. GitHub reports `disabled_inactivity` for the CI workflow, so the push has no hosted run. Wire-format integration requires separate protocol support. Pre-existing agent tooling and configuration edits are outside this batch.
