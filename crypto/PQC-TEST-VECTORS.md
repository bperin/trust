# Post-quantum test vectors

The fixtures contain selected public test data. The JSON files retain each upstream test case ID and use base64 for byte strings. The private-key values and seeds are published test inputs.

| Fixture | Source |
| --- | --- |
| `mlkem/testdata/acvp_keygen.json` | [NIST ML-KEM key generation](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203) |
| `mlkem/testdata/acvp_invalid_public_key.json` | [NIST ML-KEM encapsulation-key checks](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203) |
| `mldsa/testdata/acvp_keygen.json` | [NIST ML-DSA key generation](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204) |
| `mldsa/testdata/acvp_verify.json` | [NIST ML-DSA pure signature verification](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204) |
| `slhdsa/testdata/acvp_verify.json` | [NIST SLH-DSA pure signature generation](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205) |
| `mlkem/testdata/wycheproof_decaps.json`, `mldsa/testdata/wycheproof_verify.json` | [C2SP Wycheproof](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1), from `mlkem_{512,768,1024}_test.json` and `mldsa_{44,65,87}_verify_test.json` respectively |

The SLH-DSA cases verify one published signature for every parameter set. The selected Wycheproof ML-KEM cases include same-length modified ciphertexts with the expected fallback secret as well as inputs with invalid lengths. Wycheproof files were excerpted and reformatted from the source and carry the [Apache 2.0 license](WYCHEPROOF-LICENSE).
