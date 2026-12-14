#!/usr/bin/env python3
"""Fail-closed negative tests for verifier/verify_cleanroom.py.

Confirms that verification FAILS CLOSED (exits non-zero) on:
  1. Modified tracked file (SHA-256 mismatch)
  2. Extra unlisted file in workspace (100% SHA256SUMS coverage enforcement)
  3. Missing required C99 compiler (--require-c-compiler --compilers nonexistent_cc_999)
  4. Tampered detached Ed25519 signature (when `cryptography` is installed)

Zero `assert` statements for `python -O -B`.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def expect_fail(case_name: str, cmd: list) -> None:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode == 0:
        raise RuntimeError(f"FAIL_CLOSED_TEST_BROKEN ({case_name}): verifier exited 0 on tampered input!")


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="epqc_neg_"))
    try:
        copy_dir = tmp / "repo"
        shutil.copytree(ROOT_DIR, copy_dir, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        verifier = copy_dir / "verifier" / "verify_cleanroom.py"

        # Case 1: Tampered tracked file -> must exit non-zero
        c1 = tmp / "case1"
        shutil.copytree(copy_dir, c1)
        (c1 / "README.md").write_text("tampered content\n", encoding="utf-8")
        expect_fail("tampered_tracked_file", [sys.executable, "-O", "-B", str(c1 / "verifier" / "verify_cleanroom.py")])

        # Case 2: Unlisted extra file -> must exit non-zero
        c2 = tmp / "case2"
        shutil.copytree(copy_dir, c2)
        (c2 / "unlisted_rogue_file.txt").write_text("rogue\n", encoding="utf-8")
        expect_fail("unlisted_extra_file", [sys.executable, "-O", "-B", str(c2 / "verifier" / "verify_cleanroom.py")])

        # Case 3: Missing required compiler -> must exit non-zero
        expect_fail(
            "missing_required_compiler",
            [sys.executable, "-O", "-B", str(verifier), "--require-c-compiler", "--compilers", "nonexistent_cc_999"],
        )

        # Case 4: Tampered detached Ed25519 signature -> must exit non-zero when cryptography is available
        ran_ed = False
        try:
            import cryptography  # noqa: F401
            c4 = tmp / "case4"
            shutil.copytree(copy_dir, c4)
            sig_path = c4 / "TERMINAL_ADJUDICATION.json.sig"
            sig_obj = json.loads(sig_path.read_text(encoding="utf-8"))
            sig_obj["signature_b64"] = "AAAA" + sig_obj["signature_b64"][4:]
            sig_path.write_text(json.dumps(sig_obj), encoding="utf-8")
            expect_fail(
                "tampered_ed25519_sig",
                [sys.executable, "-O", "-B", str(c4 / "verifier" / "verify_cleanroom.py"), "--verify-signatures-only", "--require-ed25519"],
            )
            ran_ed = True
        except ImportError:
            pass

        print(json.dumps({
            "tampered_tracked_file_rejected": True,
            "unlisted_extra_file_rejected": True,
            "missing_required_compiler_rejected": True,
            "tampered_ed25519_sig_rejected": ran_ed if ran_ed else "SKIPPED_NO_CRYPTOGRAPHY",
            "verdict": "PASS",
        }, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
