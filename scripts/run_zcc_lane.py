#!/usr/bin/env python3
"""Optional ZCC Portability & Parity Qualification Lane (Win64 Native + WASM32).

Compiles `src/eip8483_conformance.c` with:
  1. Established reference compilers (`gcc`, `clang` on PATH or via `--use-wsl-ref`)
  2. Optional `zcc` native Win64 (`--zcc` CLI flag or `ZCC_BIN` env var)
  3. Optional `zcc --target=wasm32` executed under Node.js WebAssembly linear memory

Verifies byte-for-byte parity against `expected_outputs.json["c99_expected_output"]`.
Writes sanitized tool versions and hashes (never local user paths) to
`evidence/zcc_qualification_receipt.json`.
Zero `assert` statements for `python -O -B`.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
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


def run_ref_compiler(compiler: str, src_dir: Path, src_file: Path, expected: dict, use_wsl: bool) -> dict:
    if use_wsl:
        wsl_src_dir = win_to_wsl(src_dir)
        wsl_src = win_to_wsl(src_file)
        tmp_sub = f"/tmp/epqc_ref_{compiler}_{os.getpid()}"
        out_bin = f"{tmp_sub}/eip8483_{compiler}"
        try:
            p_ver = subprocess.run(["wsl", compiler, "--version"], capture_output=True, text=True, timeout=20)
            ver_line = p_ver.stdout.splitlines()[0].strip() if p_ver.stdout else compiler
            p = subprocess.run(
                ["wsl", "bash", "-c",
                 f"mkdir -p '{tmp_sub}' && {compiler} -std=c99 -O2 -Wall -Wextra -Werror -I'{wsl_src_dir}' '{wsl_src}' -o '{out_bin}' && '{out_bin}'"],
                capture_output=True, text=True, timeout=60,
            )
            if p.returncode != 0:
                raise RuntimeError(f"WSL {compiler} failed: {p.stdout}\n{p.stderr}")
            parsed = json.loads(p.stdout)
            if parsed != expected:
                raise RuntimeError(f"WSL {compiler} output mismatch: {parsed}")
            p_hash = subprocess.run(["wsl", "sha256sum", out_bin], capture_output=True, text=True, timeout=20)
            bin_sha = p_hash.stdout.split()[0] if p_hash.returncode == 0 and p_hash.stdout else ""
            return {
                "version": ver_line,
                "platform": "WSL2 Linux x86_64",
                "binary_sha256": bin_sha,
                "exit_code": p.returncode,
                "raw_stdout": p.stdout.strip(),
                "matches_expected": True,
            }
        finally:
            subprocess.run(["wsl", "rm", "-rf", tmp_sub], capture_output=True, timeout=20)

    tmp = Path(tempfile.mkdtemp(prefix=f"epqc_ref_{compiler}_"))
    try:
        out_bin = tmp / ("eip8483.exe" if os.name == "nt" else "eip8483")
        p_ver = subprocess.run([compiler, "--version"], capture_output=True, text=True, timeout=20)
        ver_line = p_ver.stdout.splitlines()[0].strip() if p_ver.stdout else compiler
        p_cc = subprocess.run(
            [compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{src_dir}", str(src_file), "-o", str(out_bin)],
            capture_output=True, text=True, timeout=60,
        )
        if p_cc.returncode != 0:
            raise RuntimeError(f"{compiler} compile failed: {p_cc.stdout}\n{p_cc.stderr}")
        p_run = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=30)
        if p_run.returncode != 0:
            raise RuntimeError(f"{compiler} run failed: {p_run.stdout}\n{p_run.stderr}")
        parsed = json.loads(p_run.stdout)
        if parsed != expected:
            raise RuntimeError(f"{compiler} output mismatch: {parsed}")
        return {
            "version": ver_line,
            "platform": f"{os.name} host",
            "binary_sha256": sha256_bytes(out_bin.read_bytes()),
            "exit_code": p_run.returncode,
            "raw_stdout": p_run.stdout.strip(),
            "matches_expected": True,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_zcc_win64(zcc: Path, src_dir: Path, src_file: Path, expected: dict) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="epqc_zcc_win64_"))
    try:
        out_exe = tmp / "eip8483_zcc.exe"
        p_cc = subprocess.run([str(zcc), f"-I{src_dir}", str(src_file), "-o", str(out_exe)], capture_output=True, text=True, timeout=60)
        if p_cc.returncode != 0:
            raise RuntimeError(f"zcc Win64 compile failed: {p_cc.stdout}\n{p_cc.stderr}")
        p_run = subprocess.run([str(out_exe)], capture_output=True, text=True, timeout=30)
        if p_run.returncode != 0:
            raise RuntimeError(f"zcc Win64 exe failed (rc={p_run.returncode}): {p_run.stdout}\n{p_run.stderr}")
        parsed = json.loads(p_run.stdout)
        if parsed != expected:
            raise RuntimeError(f"zcc Win64 output mismatch: {parsed}")
        return {
            "platform": "Windows x86_64 (PE32+)",
            "binary_sha256": sha256_bytes(out_exe.read_bytes()),
            "exit_code": p_run.returncode,
            "raw_stdout": p_run.stdout.strip(),
            "matches_expected": True,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_zcc_wasm32(zcc: Path, node_bin: str, src_dir: Path, src_file: Path, expected: dict) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="epqc_zcc_wasm32_"))
    try:
        out_wasm = tmp / "eip8483_zcc.wasm"
        p_cc = subprocess.run(
            [str(zcc), "--target=wasm32", "-DNO_STDIO_MAIN", f"-I{src_dir}", str(src_file), "-o", str(out_wasm)],
            capture_output=True, text=True, timeout=60,
        )
        if p_cc.returncode != 0:
            raise RuntimeError(f"zcc WASM32 compile failed: {p_cc.stdout}\n{p_cc.stderr}")
        wasm_bytes = out_wasm.read_bytes()
        if wasm_bytes[:4] != b"\x00asm":
            raise RuntimeError("Invalid WASM magic bytes")

        node_script = """
const fs = require('fs');
(async () => {
  const bytes = fs.readFileSync(process.argv[2]);
  const mod = await WebAssembly.instantiate(bytes, {});
  const ex = mod.instance.exports;
  const mem = new Uint8Array(ex.memory.buffer);
  const mask = ex.run_eip8483_conformance_suite() >>> 0;
  const toHex = (ptr, n) => '0x' + Array.from(mem.slice(ptr, ptr + n)).map(b => b.toString(16).padStart(2, '0')).join('');
  console.log(JSON.stringify({
    mask: mask,
    expected_mask: 511,
    pass: mask === 511,
    validator_addr: toHex(ex.get_val_addr_ptr(), 20),
    builder_addr: toHex(ex.get_bld_addr_ptr(), 20),
    suite_digest: toHex(ex.get_suite_digest_ptr(), 32)
  }));
  process.exit(mask === 511 ? 0 : 1);
})();
"""
        runner_js = tmp / "run_wasm.js"
        runner_js.write_text(node_script, encoding="utf-8")
        p_nv = subprocess.run([node_bin, "--version"], capture_output=True, text=True, timeout=15)
        p_run = subprocess.run([node_bin, str(runner_js), str(out_wasm)], capture_output=True, text=True, timeout=30)
        if p_run.returncode != 0:
            raise RuntimeError(f"Node WASM runner failed (rc={p_run.returncode}): {p_run.stdout}\n{p_run.stderr}")
        parsed = json.loads(p_run.stdout)
        if parsed != expected:
            raise RuntimeError(f"zcc WASM32 output mismatch: {parsed}")
        return {
            "platform": f"Node.js {p_nv.stdout.strip()} WebAssembly (wasm32)",
            "binary_sha256": sha256_bytes(wasm_bytes),
            "exit_code": p_run.returncode,
            "raw_stdout": p_run.stdout.strip(),
            "matches_expected": True,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zcc", type=Path, default=None, help="Path to optional zcc compiler (or set ZCC_BIN)")
    ap.add_argument("--use-wsl-ref", action="store_true", help="Invoke gcc/clang inside WSL for reference comparison on Windows")
    ap.add_argument("--out", type=Path, default=ROOT_DIR / "evidence" / "zcc_qualification_receipt.json")
    args = ap.parse_args()

    zcc_val = args.zcc or (Path(os.environ["ZCC_BIN"]) if os.environ.get("ZCC_BIN") else None)
    if zcc_val is None or not zcc_val.is_file():
        zcc_found = shutil.which("zcc")
        zcc_val = Path(zcc_found) if zcc_found else None
    if zcc_val is None or not zcc_val.is_file():
        raise RuntimeError("Optional ZCC compiler not specified (--zcc or ZCC_BIN) and not found on PATH")

    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("Node.js not found on PATH for WASM32 execution")

    src_dir = ROOT_DIR / "src"
    src_c = src_dir / "eip8483_conformance.c"
    src_h = src_dir / "eip8483_pinned_vectors.h"
    expected = json.loads((ROOT_DIR / "expected_outputs.json").read_text(encoding="utf-8"))["c99_expected_output"]

    gcc_res = run_ref_compiler("gcc", src_dir, src_c, expected, args.use_wsl_ref)
    clang_res = run_ref_compiler("clang", src_dir, src_c, expected, args.use_wsl_ref)
    zcc_win64_res = run_zcc_win64(zcc_val, src_dir, src_c, expected)
    zcc_wasm32_res = run_zcc_wasm32(zcc_val, node_bin, src_dir, src_c, expected)

    all_raw = {
        gcc_res["raw_stdout"],
        clang_res["raw_stdout"],
        zcc_win64_res["raw_stdout"],
        zcc_wasm32_res["raw_stdout"],
    }
    if len(all_raw) != 1:
        raise RuntimeError(f"Byte-for-byte output divergence across targets: {all_raw}")

    receipt = {
        "schema": "ethereum-pq-conformance.zcc_qualification.v2",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "optional_lane_note": "ZCC is an optional portability target verified against established GCC/Clang reference compilers; standard cleanroom CI does not depend on ZCC.",
        "sources": {
            "eip8483_conformance.c": {"bytes": src_c.stat().st_size, "sha256": sha256_bytes(src_c.read_bytes())},
            "eip8483_pinned_vectors.h": {"bytes": src_h.stat().st_size, "sha256": sha256_bytes(src_h.read_bytes())},
        },
        "zcc_binary_sha256": sha256_bytes(zcc_val.read_bytes()),
        "targets": {
            "gcc_reference": gcc_res,
            "clang_reference": clang_res,
            "zcc_win64_native": zcc_win64_res,
            "zcc_wasm32_node": zcc_wasm32_res,
        },
        "byte_identical_across_all_4_targets": True,
        "verdict": "PASS",
    }
    args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"byte_identical_across_all_4_targets": True, "targets": list(receipt["targets"].keys()), "verdict": "PASS"}, indent=2))


if __name__ == "__main__":
    main()
