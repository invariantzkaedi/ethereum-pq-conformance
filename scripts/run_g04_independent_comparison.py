#!/usr/bin/env python3
"""G04 Independent Implementations & Compiler Parity Comparison.

Compares:
  1. Freestanding ZCC WASM32 binary (`browser/eip8483_conformance.wasm`) executed on Node.js
  2. Native GCC & Clang (C99) builds of `src/eip8483_conformance.c`
  3. Optional ZCC Win64 native build of `src/eip8483_conformance.c`
  4. Independent Python reference implementation (`src/eip8483_conformance.py`)
  5. Independent cryptographic oracles (Foundry `cast` + OpenSSL CLI)

Explicitly documents shared C99 implementation dependencies so compiler parity
is never conflated with independent algorithmic validation.

Zero `assert` statements for `python -O -B`. Zero hardcoded host paths.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def run_wasm(wasm_path: Path, expected_c99: dict) -> dict:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("Node.js not found on PATH")
    tmp = Path(tempfile.mkdtemp(prefix="g04_wasm_"))
    try:
        runner = tmp / "run.js"
        runner.write_text(
"""const fs = require('fs');
(async () => {
  const bytes = fs.readFileSync(process.argv[2]);
  const mod = await WebAssembly.instantiate(bytes, {});
  const ex = mod.instance.exports;
  const mem = new Uint8Array(ex.memory.buffer);
  const mask = ex.run_eip8483_conformance_suite() >>> 0;
  const toHex = (ptr, n) => '0x' + Array.from(mem.slice(ptr, ptr + n)).map(b => b.toString(16).padStart(2, '0')).join('');
  console.log(JSON.stringify({
    mask, expected_mask: 511, pass: mask === 511,
    validator_addr: toHex(ex.get_val_addr_ptr(), 20),
    builder_addr: toHex(ex.get_bld_addr_ptr(), 20),
    suite_digest: toHex(ex.get_suite_digest_ptr(), 32)
  }));
})();
""",
            encoding="utf-8",
        )
        nv = subprocess.run([node_bin, "--version"], capture_output=True, text=True, timeout=15).stdout.strip()
        p = subprocess.run([node_bin, str(runner), str(wasm_path)], capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise RuntimeError(p.stdout + p.stderr)
        parsed = json.loads(p.stdout)
        if parsed != expected_c99:
            raise RuntimeError(f"WASM32 mismatch: {parsed}")
        return {"runtime": f"Node.js {nv}", "wasm_sha256": sha256_bytes(wasm_path.read_bytes()), "output": parsed, "matches_expected": True}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_c_compiler(compiler: str, expected_c99: dict, use_wsl: bool) -> dict:
    src_dir = ROOT_DIR / "src"
    src_c = src_dir / "eip8483_conformance.c"
    if use_wsl:
        wsl_src_dir = win_to_wsl(src_dir)
        wsl_src = win_to_wsl(src_c)
        tmp_sub = f"/tmp/g04_{compiler}_{os.getpid()}"
        try:
            ver = subprocess.run(["wsl", compiler, "--version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0].strip()
            p = subprocess.run(
                ["wsl", "bash", "-c",
                 f"mkdir -p '{tmp_sub}' && {compiler} -std=c99 -O2 -Wall -Wextra -Werror -I'{wsl_src_dir}' '{wsl_src}' -o '{tmp_sub}/a.out' && '{tmp_sub}/a.out'"],
                capture_output=True, text=True, timeout=60,
            )
            if p.returncode != 0:
                raise RuntimeError(p.stdout + p.stderr)
            parsed = json.loads(p.stdout)
            if parsed != expected_c99:
                raise RuntimeError(f"{compiler} mismatch: {parsed}")
            return {"version": ver, "output": parsed, "matches_expected": True}
        finally:
            subprocess.run(["wsl", "rm", "-rf", tmp_sub], capture_output=True, timeout=20)

    tmp = Path(tempfile.mkdtemp(prefix=f"g04_{compiler}_"))
    try:
        out_bin = tmp / ("app.exe" if os.name == "nt" else "app")
        ver = subprocess.run([compiler, "--version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0].strip()
        pc = subprocess.run([compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{src_dir}", str(src_c), "-o", str(out_bin)], capture_output=True, text=True, timeout=60)
        if pc.returncode != 0:
            raise RuntimeError(pc.stdout + pc.stderr)
        pr = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=30)
        if pr.returncode != 0:
            raise RuntimeError(pr.stdout + pr.stderr)
        parsed = json.loads(pr.stdout)
        if parsed != expected_c99:
            raise RuntimeError(f"{compiler} mismatch: {parsed}")
        return {"version": ver, "output": parsed, "matches_expected": True}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_zcc_win64(zcc: Path, expected_c99: dict) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="g04_zcc64_"))
    try:
        out_exe = tmp / "app.exe"
        src_dir = ROOT_DIR / "src"
        pc = subprocess.run([str(zcc), f"-I{src_dir}", str(src_dir / "eip8483_conformance.c"), "-o", str(out_exe)], capture_output=True, text=True, timeout=60)
        if pc.returncode != 0:
            raise RuntimeError(pc.stdout + pc.stderr)
        pr = subprocess.run([str(out_exe)], capture_output=True, text=True, timeout=30)
        if pr.returncode != 0:
            raise RuntimeError(pr.stdout + pr.stderr)
        parsed = json.loads(pr.stdout)
        if parsed != expected_c99:
            raise RuntimeError(f"zcc Win64 mismatch: {parsed}")
        ver = subprocess.run([str(zcc), "--version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0].strip()
        return {"version": ver, "zcc_sha256": sha256_bytes(zcc.read_bytes()), "output": parsed, "matches_expected": True}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_oracles(expected_c99: dict, expected_py: dict) -> dict:
    cast_bin = shutil.which("cast")
    cast_out = None
    if cast_bin:
        v = subprocess.run([cast_bin, "--version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0].strip()
        k0 = subprocess.run([cast_bin, "keccak", "0x"], capture_output=True, text=True, timeout=15).stdout.strip().lower()
        derived = {}
        for label, fx in (("validator_addr", "validator_pq_registration_factory_deploy.json"), ("builder_addr", "builder_pq_registration_factory_deploy.json")):
            dep = json.loads((ROOT_DIR / "fixtures" / fx).read_text(encoding="utf-8"))
            ih = subprocess.run([cast_bin, "keccak", dep["initcode"]], capture_output=True, text=True, timeout=15).stdout.strip()
            c2 = subprocess.run([cast_bin, "create2", "--deployer", dep["factory"], "--salt", dep["salt"], "--init-code-hash", ih], capture_output=True, text=True, timeout=15).stdout
            addr = re.search(r"0x[0-9a-fA-F]{40}", c2).group(0).lower()
            if addr != expected_c99[label]:
                raise RuntimeError(f"cast {label} mismatch: {addr}")
            derived[label] = addr
        cast_out = {"version": v, "keccak_empty": k0, "create2": derived, "matches_expected": True}

    openssl_out = None
    ssl_bin = shutil.which("openssl")
    if ssl_bin:
        sv = subprocess.run([ssl_bin, "version"], capture_output=True, text=True, timeout=15).stdout.strip()
        bin_digests = {}
        for label, fx in (("validator_bin", "validator_pq_registration_request.bin"), ("builder_bin", "builder_pq_registration_request.bin")):
            out = subprocess.run([ssl_bin, "dgst", "-sha256", "-r", str(ROOT_DIR / "fixtures" / fx)], capture_output=True, text=True, timeout=15).stdout.split()[0].lower()
            if out != expected_py["eels_4183_sha256"][label]:
                raise RuntimeError(f"openssl {label} mismatch: {out}")
            bin_digests[label] = out
        openssl_out = {"version": sv, "eels_4183_sha256": bin_digests, "matches_expected": True}

    return {"foundry_cast": cast_out or "NOT_ON_PATH", "openssl": openssl_out or "NOT_ON_PATH"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zcc", type=Path, default=None)
    ap.add_argument("--use-wsl-ref", action="store_true")
    ap.add_argument("--out", type=Path, default=ROOT_DIR / "evidence" / "g04_independent_implementations.json")
    args = ap.parse_args()

    exp = json.loads((ROOT_DIR / "expected_outputs.json").read_text(encoding="utf-8"))
    exp_c99 = exp["c99_expected_output"]
    exp_py = exp["standalone_python"]

    # Independent Python implementation
    py_proc = subprocess.run([sys.executable, "-O", "-B", str(ROOT_DIR / "src" / "eip8483_conformance.py")], capture_output=True, text=True, timeout=30)
    if py_proc.returncode != 0:
        raise RuntimeError(py_proc.stdout + py_proc.stderr)
    py_actual = json.loads(py_proc.stdout)
    if py_actual != exp_py:
        raise RuntimeError("Python reference mismatch")

    wasm_res = run_wasm(ROOT_DIR / "browser" / "eip8483_conformance.wasm", exp_c99)
    gcc_res = run_c_compiler("gcc", exp_c99, args.use_wsl_ref)
    clang_res = run_c_compiler("clang", exp_c99, args.use_wsl_ref)
    zcc64_res = run_zcc_win64(args.zcc, exp_c99) if (args.zcc and args.zcc.is_file()) else "SKIPPED_NO_ZCC"
    oracles = check_oracles(exp_c99, exp_py)

    report = {
        "schema": "ethereum-pq-conformance.g04_independent_comparison.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "shared_implementation_dependencies_disclosure": {
            "compiler_parity_targets": ["zcc_wasm32", "gcc_c99", "clang_c99", "zcc_win64"],
            "shared_source": ["src/eip8483_conformance.c", "src/eip8483_pinned_vectors.h"],
            "epistemic_note": "Agreement across ZCC WASM32, ZCC Win64, GCC, and Clang proves deterministic cross-compiler translation of the same C99 implementation; it is NOT treated as independent algorithmic validation.",
            "independent_algorithmic_implementations": [
                "src/eip8483_conformance.py (independent Python Keccak-256 + CREATE2 + EVM push scanner over raw fixture files)",
                "browser/studio.html pure-JS BigInt Keccak-256 + CREATE2 + EVM scanner (verified in G05 across Chromium/Firefox/WebKit)",
                "Foundry cast oracle (keccak + create2)",
                "OpenSSL CLI SHA-256 oracle"
            ],
        },
        "compiler_parity_c99": {
            "zcc_wasm32_node": wasm_res,
            "gcc_c99": gcc_res,
            "clang_c99": clang_res,
            "zcc_win64_native": zcc64_res,
        },
        "independent_python_reference": {
            "python_version": sys.version.split()[0],
            "validator_addr": py_actual["validator_addr"],
            "builder_addr": py_actual["builder_addr"],
            "eels_4183_sha256": py_actual["eels_4183_sha256"],
            "sys_asm_60_devnet0_sha256": py_actual["sys_asm_60_devnet0_sha256"],
            "matches_expected": True,
        },
        "external_oracles": oracles,
        "cross_implementation_agreement": True,
        "verdict": "PASS",
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "compiler_parity_targets_passed": ["zcc_wasm32_node", "gcc_c99", "clang_c99"] + (["zcc_win64_native"] if isinstance(zcc64_res, dict) else []),
        "independent_python_match": True,
        "foundry_cast_match": isinstance(oracles["foundry_cast"], dict),
        "openssl_match": isinstance(oracles["openssl"], dict),
        "verdict": "PASS",
    }, indent=2))


if __name__ == "__main__":
    main()
