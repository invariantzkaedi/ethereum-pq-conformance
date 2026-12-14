# Release Notes — v1.0.0 (`PUBLICATION_CANDIDATE`)

## Summary

Initial publication candidate for `invariantzkaedi/ethereum-pq-conformance`, packaging an independent, zero-ZCC-required Ethereum EIP-8483 conformance verification suite alongside a reconciled, deduplicated multi-repository coverage inventory and signed provenance.

## Highlights

- **Independent Implementations:** Freestanding C99 (`src/eip8483_conformance.c`) and stdlib-only Python (`src/eip8483_conformance.py`) harnesses matching external oracle results (`Foundry cast 1.9.0`, `pycryptodome 3.23.0` / `eth_hash 0.8.0`, `OpenSSL 3.5.5`, `GCC 15.2.0`, `Clang 21.1.8`).
- **Standard Cleanroom Verification & Fail-Closed Tests:** `verifier/verify_cleanroom.py` requires no proprietary tools and is backed by negative tests in `tests/test_verify_cleanroom_fail_closed.py`.
- **Optional ZCC Parity Lane:** Optional `scripts/run_zcc_lane.py` establishes byte-for-byte parity across GCC, Clang, Win64 native, and freestanding `--target=wasm32` (`Node.js`).
- **Clean MIT + CC0-1.0 Licensing:** Strictly `MIT` and `CC0-1.0` with per-file categorization in `LICENSES/SPDX_INVENTORY.json` and zero `LGPL-3.0` redistribution.
- **Reconciled Upstream Coverage Ledger:** Distinguishes `477` raw recorded pass lines, `237` contract-qualified distinct test functions, `7` Go parent container tests, and `282` distinct terminal leaf cases (`188` cross-revision `sys-asm` executions reported separately).
- **Signed Provenance & Deterministic Release Artifacts:** `100%` `SHA256SUMS`, detached Ed25519 signatures, and reproducible `.tar.gz` and `.zip` archives.
