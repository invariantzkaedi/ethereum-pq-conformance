# ethereum-pq-conformance

Portable Ethereum post-quantum protocol conformance and reproducibility toolkit for **EIP-8483** (PQ Validator/Builder Registration). Provides independent zero-dependency C99 and Python implementations, pinned `CC0-1.0` and `MIT` upstream fixtures, cross-compiler consistency verification, independent cryptographic reference provenance (`Foundry cast`, `pycryptodome`/`eth_hash`, `OpenSSL`), and signed integrity manifests.

**Release Candidate:** `v1.0.0` (`PUBLICATION_CANDIDATE` — prepared for `invariantzkaedi/ethereum-pq-conformance`; hosted GitHub CI and public release pending).

## Cleanroom Quickstart (No ZCC Required)

Requires only Python >= 3.10 (stdlib) and a standard C99 compiler (`gcc` or `clang`). Optionally install `cryptography==46.0.5` to verify detached Ed25519 signatures.

### Linux / WSL

```bash
python3 -O -B verifier/verify_cleanroom.py --require-c-compiler --compilers gcc,clang
```

With detached Ed25519 signature verification and fail-closed negative tests:

```bash
python3 -m pip install cryptography==46.0.5
python3 -O -B verifier/verify_cleanroom.py --require-c-compiler --compilers gcc,clang --require-ed25519
python3 -O -B tests/test_verify_cleanroom_fail_closed.py
```

### Windows

```powershell
python -O -B verifier/verify_cleanroom.py
```

If GCC or Clang is available on `PATH` (such as on GitHub Actions `windows-latest`), pass `--require-c-compiler` (and `--require-ed25519` when `cryptography` is installed). See [REPRODUCIBILITY.md](REPRODUCIBILITY.md) for the exact distinction between local Windows stdlib verification and WSL native C99 compilation.

### Optional ZCC Lane

Optional Win64 native and `--target=wasm32` (Node.js) comparison against GCC and Clang:

```powershell
python -O -B scripts/run_zcc_lane.py --zcc <path-to-zcc>
```

## Expected Deterministic Outputs

All verified targets must match [expected_outputs.json](expected_outputs.json):

- **Validator CREATE2 Address:** `0x00009057c3716d5de8f80c9222b4a07950008483`
- **Builder CREATE2 Address:** `0x0000dc6522e0ee0a3de46bcc39423fd2eb0b8483`
- **C99 Conformance Bitmask:** `511` (`0x1FF`, all 9 checks passing)
- **Suite Digest:** `0x80b2d5cb61348e8faff643132869ae3a77ffcc6f117367de07cfe6b3e9ada152`

## Reconciled Upstream Coverage Context

Deduplicated metrics computed by [compute_deduplicated_coverage.py](scripts/compute_deduplicated_coverage.py) in [COVERAGE_DEDUPLICATION.json](evidence/COVERAGE_DEDUPLICATION.json):

- **`477`** raw recorded pass lines across 6 pinned runs (`sys-asm#62`, `sys-asm#60@e00c527`, `sys-asm#60@fa4dbd67`, `consensus-specs#5990`, `execution-specs#4183`, `go-ethereum#36376`)
- **`237`** distinct contract-qualified test functions / top-level Go tests
- **`7`** Go parent container tests dispatching subtests (tracked separately from terminal leaves)
- **`282`** distinct terminal leaf cases (`188` additional runs provide cross-revision coverage across `sys-asm` commits)

## Licensing, Provenance & Boundaries

- **Spdx Policy:** Strictly `MIT` and `CC0-1.0` ([LICENSE](LICENSE), [NOTICE](NOTICE), [SPDX_INVENTORY.json](LICENSES/SPDX_INVENTORY.json)). Zero `LGPL-3.0` files redistributed.
- **Explicit Boundaries:** See [LIMITATIONS.md](LIMITATIONS.md) and [TERMINAL_ADJUDICATION.json](TERMINAL_ADJUDICATION.json). Zero Ethereum upstream mutations are authorized or performed.
