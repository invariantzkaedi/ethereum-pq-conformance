# Reproducibility Guide

## 1. Verifying This Repository Directly

### Linux / WSL2 Ubuntu

```bash
python3 -O -B verifier/verify_cleanroom.py --require-c-compiler --compilers gcc,clang
```

To verify detached Ed25519 signatures (`SHA256SUMS.sig`, `TERMINAL_ADJUDICATION.json.sig`):

```bash
python3 -m pip install cryptography==46.0.5
python3 -O -B verifier/verify_cleanroom.py --require-c-compiler --compilers gcc,clang --require-ed25519
python3 -O -B tests/test_verify_cleanroom_fail_closed.py
python3 -O -B scripts/audit_release_hygiene.py
```

### Windows Native vs. WSL Scope Distinction

- **Windows Native Local Host:** Standard Windows Python (`3.12+`) runs `python -O -B verifier/verify_cleanroom.py`, verifying `100%` of `SHA256SUMS`, `src/eip8483_conformance.py`, and Foundry `cast` (when installed). When native Windows GCC/Clang or Python `cryptography` is absent, C99 native compilation and Ed25519 verification are **not claimed as natively verified on Windows** locally — native GCC `15.2.0`, Clang `21.1.8`, and `cryptography 46.0.5` were exercised locally under **WSL2 Ubuntu**, while both OS paths run mandatory `--require-c-compiler --require-ed25519` under `.github/workflows/conformance-ci.yml`.
- **Windows with MinGW/LLVM & `cryptography` installed (e.g., `windows-latest` CI):**
  ```powershell
  python -O -B verifier/verify_cleanroom.py --require-c-compiler --require-ed25519
  python -O -B tests/test_verify_cleanroom_fail_closed.py
  ```

## 2. Verifying Detached Release Archives

Given `ethereum-pq-conformance-v1.0.0.tar.gz`, `ethereum-pq-conformance-v1.0.0.zip`, `RELEASE_SHA256SUMS`, `RELEASE_SHA256SUMS.sig`, and `ed25519_public.pem`:

1. Verify archive SHA-256 digests against `RELEASE_SHA256SUMS` (`sha256sum -c RELEASE_SHA256SUMS` or PowerShell `Get-FileHash`).
2. Verify `RELEASE_SHA256SUMS.sig` against `ed25519_public.pem`.
3. Extract into a fresh directory and run `verify_cleanroom.py` from the extracted root.

## 3. Reproducing Coverage Deduplication

Against archived upstream test logs (`sys_asm_pr62_2b0cdb69_forge.log`, `sys_asm_pr60_e00c527_forge.log`, `sys_asm_pr60_fa4dbd67_forge.log`, `consensus_specs_5990_pytest.log`, `g12_eels_pr4183_pytest.log`, `g13_geth_go_test.log`):

```bash
python3 -O -B scripts/compute_deduplicated_coverage.py --receipts-dir <path-to-archived-logs>
```

## 4. Optional ZCC Portability Comparison

```powershell
python -O -B scripts/run_zcc_lane.py --zcc <path-to-zcc>
```
