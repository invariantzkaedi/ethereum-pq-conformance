#!/usr/bin/env python3
"""Standard Cleanroom Verifier for ethereum-pq-conformance (zero ZCC required).

Verifies:
  1. 100% SHA256SUMS manifest coverage (excluding SHA256SUMS and SHA256SUMS.sig)
  2. Detached Ed25519 signatures (SHA256SUMS.sig, TERMINAL_ADJUDICATION.json.sig)
  3. Standalone stdlib Python harness (`src/eip8483_conformance.py`) vs `expected_outputs.json`
  4. Standard C99 compilation & execution (`gcc`, `clang`, `cc`, `cl`) vs `expected_outputs.json`
  5. Optional Foundry `cast` Keccak/CREATE2 oracle cross-check

Zero `assert` statements so behavior is identical under `python -O -B`.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(msg: str) -> None:
    raise RuntimeError(f"CLEANROOM_VERIFY_FAIL: {msg}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_sha256sums(root: Path) -> int:
    sums_path = root / "SHA256SUMS"
    if not sums_path.is_file():
        fail("SHA256SUMS file is missing")
    recorded = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            fail(f"Malformed SHA256SUMS line: {line}")
        digest = parts[0].lower()
        rel = parts[1]
        fp = root / rel
        if not fp.is_file():
            fail(f"Missing file listed in SHA256SUMS: {rel}")
        actual = sha256_file(fp)
        if actual != digest:
            fail(f"SHA-256 mismatch for {rel}: actual={actual} expected={digest}")
        recorded[rel] = actual

    actual_files = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git", ".pytest_cache")]
        for fn in filenames:
            if fn == ".git" or fn.endswith(".pyc"):
                continue
            rel = (Path(dirpath) / fn).relative_to(root).as_posix()
            if rel in ("SHA256SUMS", "SHA256SUMS.sig"):
                continue
            actual_files.add(rel)

    if set(recorded.keys()) != actual_files:
        diff = sorted(set(recorded.keys()) ^ actual_files)
        fail(f"SHA256SUMS 100% coverage mismatch: {diff}")
    return len(recorded)


def verify_ed25519(root: Path, required: bool) -> str:
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        if required:
            fail("cryptography package not installed but --require-ed25519 was specified")
        return "SKIPPED_NO_CRYPTOGRAPHY"

    pub_path = root / "verifier" / "ed25519_public.pem"
    if not pub_path.is_file():
        fail("verifier/ed25519_public.pem missing")
    pub = load_pem_public_key(pub_path.read_bytes())

    for target_name in ("SHA256SUMS", "TERMINAL_ADJUDICATION.json"):
        target = root / target_name
        sig_file = root / f"{target_name}.sig"
        if not target.is_file() or not sig_file.is_file():
            fail(f"Missing target or signature for {target_name}")
        sig_obj = json.loads(sig_file.read_text(encoding="utf-8"))
        data = target.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != sig_obj.get("target_sha256"):
            fail(f"Target SHA-256 mismatch inside {sig_file.name}")
        pub.verify(base64.b64decode(sig_obj["signature_b64"]), data)
    return "VERIFIED"


def run_c_compiler(root: Path, compiler: str, expected_c99: dict) -> dict:
    src_dir = root / "src"
    src_file = src_dir / "eip8483_conformance.c"
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"epqc_{compiler}_"))
    try:
        exe_name = "eip8483_conformance.exe" if os.name == "nt" else "eip8483_conformance"
        out_bin = tmp_dir / exe_name
        comp_base = Path(compiler).stem.lower()
        if comp_base == "cl":
            cmd = [
                compiler, "/nologo", "/O2", "/W3",
                f"/I{src_dir}", str(src_file), f"/Fe:{out_bin}",
            ]
        else:
            cmd = [
                compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{src_dir}", str(src_file), "-o", str(out_bin),
            ]
        p_cc = subprocess.run(cmd, cwd=str(tmp_dir), capture_output=True, text=True, timeout=60)
        if p_cc.returncode != 0:
            fail(f"{compiler} compilation failed (rc={p_cc.returncode}): {p_cc.stdout}\n{p_cc.stderr}")
        p_run = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=30)
        if p_run.returncode != 0:
            fail(f"{compiler} binary exited rc={p_run.returncode}: {p_run.stdout}\n{p_run.stderr}")
        parsed = json.loads(p_run.stdout)
        if parsed != expected_c99:
            fail(f"{compiler} output mismatch:\nactual={parsed}\nexpected={expected_c99}")
        return {"compiler": compiler, "raw_stdout": p_run.stdout.strip(), "binary_sha256": sha256_file(out_bin)}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def check_cast_oracle(root: Path, expected_c99: dict, required: bool) -> str:
    cast_bin = shutil.which("cast")
    if not cast_bin:
        candidate = Path.home() / ".foundry" / "bin" / "cast"
        if candidate.is_file():
            cast_bin = str(candidate)
    if not cast_bin:
        if required:
            fail("Foundry cast not found on PATH or ~/.foundry/bin/cast")
        return "SKIPPED_NO_CAST"

    p_k = subprocess.run([cast_bin, "keccak", "0x"], capture_output=True, text=True, timeout=20)
    if p_k.returncode != 0 or p_k.stdout.strip().lower() != "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        fail(f"cast keccak('0x') failed or mismatched: {p_k.stdout} {p_k.stderr}")

    for label, fx_name, expected_key in (
        ("validator", "validator_pq_registration_factory_deploy.json", "validator_addr"),
        ("builder", "builder_pq_registration_factory_deploy.json", "builder_addr"),
    ):
        dep = json.loads((root / "fixtures" / fx_name).read_text(encoding="utf-8"))
        init_hash = subprocess.run([cast_bin, "keccak", dep["initcode"]], capture_output=True, text=True, timeout=20)
        if init_hash.returncode != 0:
            fail(f"cast keccak {label} initcode failed: {init_hash.stderr}")
        p_c2 = subprocess.run(
            [cast_bin, "create2", "--deployer", dep["factory"], "--salt", dep["salt"], "--init-code-hash", init_hash.stdout.strip()],
            capture_output=True, text=True, timeout=20,
        )
        if p_c2.returncode != 0:
            fail(f"cast create2 {label} failed: {p_c2.stderr}")
        m_addr = re.search(r"0x[0-9a-fA-F]{40}", p_c2.stdout)
        derived = m_addr.group(0).lower() if m_addr else ""
        if derived != expected_c99[expected_key]:
            fail(f"cast create2 {label} mismatch: {derived} != {expected_c99[expected_key]}")
    return "VERIFIED"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--compilers", default="", help="Comma-separated compiler names (default: auto-detect gcc,clang,cc)")
    ap.add_argument("--require-c-compiler", action="store_true")
    ap.add_argument("--require-ed25519", action="store_true")
    ap.add_argument("--require-cast", action="store_true")
    ap.add_argument("--verify-signatures-only", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    sums_count = verify_sha256sums(root)
    sig_status = verify_ed25519(root, args.require_ed25519)

    if args.verify_signatures_only:
        print(json.dumps({
            "sha256sums_verified_files": sums_count,
            "ed25519_signatures": sig_status,
            "verdict": "PASS",
        }, indent=2))
        return

    expected = json.loads((root / "expected_outputs.json").read_text(encoding="utf-8"))

    # Run Python harness
    p_py = subprocess.run(
        [sys.executable, "-O", "-B", str(root / "src" / "eip8483_conformance.py")],
        capture_output=True, text=True, timeout=30,
    )
    if p_py.returncode != 0:
        fail(f"Python harness failed: {p_py.stdout}\n{p_py.stderr}")
    py_out = json.loads(p_py.stdout)
    if py_out != expected["standalone_python"]:
        fail(f"Python harness output mismatch:\nactual={py_out}\nexpected={expected['standalone_python']}")

    # Run available standard C99 compilers (no ZCC)
    requested = [c.strip() for c in args.compilers.split(",") if c.strip()] if args.compilers else ["gcc", "clang", "cc"]
    c_results = []
    for comp in requested:
        if shutil.which(comp):
            c_results.append(run_c_compiler(root, comp, expected["c99_expected_output"]))
        elif args.compilers:
            fail(f"Requested compiler not found on PATH: {comp}")

    if args.require_c_compiler and not c_results:
        fail("No standard C99 compiler available on PATH and --require-c-compiler was set")

    cast_status = check_cast_oracle(root, expected["c99_expected_output"], args.require_cast)

    print(json.dumps({
        "sha256sums_verified_files": sums_count,
        "ed25519_signatures": sig_status,
        "python_standalone_pass": True,
        "c99_compilers_verified": [r["compiler"] for r in c_results],
        "cast_oracle": cast_status,
        "zcc_required": False,
        "verdict": "PASS",
    }, indent=2))


if __name__ == "__main__":
    main()
