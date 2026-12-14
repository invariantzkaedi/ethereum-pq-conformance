# Architecture

## Design Principles

1. **Zero-ZCC Standard Cleanroom Path:** Other engineers can reproduce every check using standard Python >= 3.10 stdlib and GCC/Clang without installing proprietary or experimental toolchains.
2. **Fail-Closed Integrity:** `verifier/verify_cleanroom.py` enforces 100% file coverage under `SHA256SUMS`, detached Ed25519 signature checks (`SHA256SUMS.sig`, `TERMINAL_ADJUDICATION.json.sig`), and exact JSON equality against `expected_outputs.json`. Negative tests in `tests/test_verify_cleanroom_fail_closed.py` verify every failure mode rejects with non-zero exit status.
3. **Separated Evidence & Coverage Accounting:** Static inspection, standalone harnesses, archived upstream test suites, environment-specific local verification, hosted CI, and independent third-party reproduction are tracked as non-interchangeable tiers in [EVIDENCE_CLASSIFICATION.json](evidence/EVIDENCE_CLASSIFICATION.json).
4. **Clean MIT + CC0-1.0 Licensing:** Third-party fixtures retain original upstream copyright notices and are separated in [SPDX_INVENTORY.json](LICENSES/SPDX_INVENTORY.json) into source code, third-party fixtures, and generated evidence/documentation.

## Component Overview

- **`src/`**: Portable freestanding C99 harness (`eip8483_conformance.c`, `eip8483_pinned_vectors.h`) and stdlib Python verifier (`eip8483_conformance.py`). Neither uses `assert` statements so behavior is invariant under `python -O -B`.
- **`fixtures/`**: Pinned binary/JSON fixtures (`CC0-1.0`) and bytecode hex artifacts (`MIT`) plus revision/SHA-256 index (`pinned_revisions.json`).
- **`verifier/`**: `verify_cleanroom.py` and detached Ed25519 verification public key (`ed25519_public.pem`).
- **`tests/`**: Fail-closed negative test suite (`test_verify_cleanroom_fail_closed.py`).
- **`scripts/`**:
  - `compute_deduplicated_coverage.py` — Reproducible parser computing raw pass lines, distinct test functions, parent container tests, and distinct terminal leaves from archived test logs.
  - `audit_release_hygiene.py` — Secret, personal-path, LGPL-exclusion, SPDX-completeness, and SHA-pinned GitHub Action audit.
  - `run_zcc_lane.py` — Optional Win64 & WASM32 comparison harness against `gcc` and `clang`.
- **`evidence/`**: Deterministic coverage, candidate register, evidence tier matrix, and optional ZCC parity receipts.
