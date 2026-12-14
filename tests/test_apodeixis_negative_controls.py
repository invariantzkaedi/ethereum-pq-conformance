#!/usr/bin/env python3
"""G09 Comprehensive Negative Controls (Fail-Closed Enforcement).

Verifies explicit non-zero rejection across 8 fault classes in an isolated copy:
  1. Corrupted binary fixture (fixtures/validator_pq_registration_request.bin)
  2. Modified SHA256SUMS manifest & unlisted file
  3. Invalid detached Ed25519 signatures (when `cryptography` is available)
  4. Truncated WASM32 binary (`browser/eip8483_conformance.wasm[:64]`)
  5. Incorrect expected output value (`expected_outputs.json` altered validator_addr)
  6. Missing mandatory compiler / unsupported compiler environment
  7. Structured fixture `details` validation rejections (missing, wrong type, wrong value)
  8. Pages public isolation violations (extra file, extra subdir, divergent HTML, symlink)

Zero `assert` statements for `python -O -B`.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def expect_fail(name: str, cmd: list) -> None:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode == 0:
        raise RuntimeError(f"G09_NEGATIVE_CONTROL_BROKEN ({name}): exited 0 unexpectedly!")


def load_vbc_module():
    vbc_path = ROOT_DIR / "scripts" / "verify_browser_cleanroom.py"
    spec = importlib.util.spec_from_file_location("vbc_mod", vbc_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def expect_raises(name: str, fn, *args, **kwargs) -> None:
    try:
        fn(*args, **kwargs)
    except Exception:
        return
    raise RuntimeError(f"G09_NEGATIVE_CONTROL_BROKEN ({name}): did not raise!")


def main() -> None:
    vbc = load_vbc_module()
    tmp = Path(tempfile.mkdtemp(prefix="g09_neg_"))
    try:
        base = tmp / "repo"
        shutil.copytree(ROOT_DIR, base, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))

        # 1. Corrupted binary fixture
        c1 = tmp / "c1_corrupt_fixture"
        shutil.copytree(base, c1)
        bf = c1 / "fixtures" / "validator_pq_registration_request.bin"
        raw = bytearray(bf.read_bytes())
        raw[0] ^= 0xFF
        bf.write_bytes(bytes(raw))
        expect_fail("corrupted_fixture_cleanroom", [sys.executable, "-O", "-B", str(c1 / "verifier" / "verify_cleanroom.py")])
        expect_fail("corrupted_fixture_python", [sys.executable, "-O", "-B", str(c1 / "src" / "eip8483_conformance.py")])

        # 2. Modified SHA256SUMS manifest
        c2 = tmp / "c2_bad_manifest"
        shutil.copytree(base, c2)
        sums = c2 / "SHA256SUMS"
        sums.write_text(sums.read_text(encoding="utf-8") + ("0" * 64) + "  nonexistent.txt\n", encoding="utf-8")
        expect_fail("modified_sha256sums", [sys.executable, "-O", "-B", str(c2 / "verifier" / "verify_cleanroom.py")])

        # 3. Invalid Ed25519 signatures
        sig_rejected = False
        try:
            import cryptography  # noqa: F401
            c3 = tmp / "c3_bad_sig"
            shutil.copytree(base, c3)
            sp = c3 / "SHA256SUMS.sig"
            so = json.loads(sp.read_text(encoding="utf-8"))
            so["signature_b64"] = "BBBB" + so["signature_b64"][4:]
            sp.write_text(json.dumps(so), encoding="utf-8")
            expect_fail(
                "invalid_sha256sums_sig",
                [sys.executable, "-O", "-B", str(c3 / "verifier" / "verify_cleanroom.py"), "--verify-signatures-only", "--require-ed25519"],
            )
            sig_rejected = True
        except ImportError:
            pass

        # 4. Truncated WASM binary
        c4_wasm = tmp / "truncated.wasm"
        c4_wasm.write_bytes((base / "browser" / "eip8483_conformance.wasm").read_bytes()[:64])
        expect_fail(
            "truncated_wasm32",
            [sys.executable, "-O", "-B", str(base / "scripts" / "audit_wasm32_binary.py"), str(c4_wasm), "--require-zero-imports"],
        )

        # 5. Altered expected output value
        c5 = tmp / "c5_bad_expected"
        shutil.copytree(base, c5)
        ep = c5 / "expected_outputs.json"
        eo = json.loads(ep.read_text(encoding="utf-8"))
        eo["standalone_python"]["validator_addr"] = "0x000000000000000000000000000000000000dead"
        ep.write_text(json.dumps(eo), encoding="utf-8")
        expect_fail("altered_expected_output", [sys.executable, "-O", "-B", str(c5 / "verifier" / "verify_cleanroom.py")])

        # 6. Unsupported / missing compiler environment
        expect_fail(
            "unsupported_compiler_env",
            [sys.executable, "-O", "-B", str(base / "verifier" / "verify_cleanroom.py"), "--require-c-compiler", "--compilers", "nonexistent_compiler_999"],
        )

        # 7. Structured fixture `details` rejections
        expect_raises("details_missing", vbc.validate_fixture_result, {"valid": True, "kind": "evm_bytecode_hex", "summary": "ok"}, "evm_bytecode_hex", {"leaf0_guard": True})
        expect_raises("details_non_dict", vbc.validate_fixture_result, {"valid": True, "kind": "evm_bytecode_hex", "summary": "ok", "details": "bad"}, "evm_bytecode_hex", {"leaf0_guard": True})
        expect_raises("details_wrong_type_bool_vs_str", vbc.validate_fixture_result, {"valid": True, "kind": "evm_bytecode_hex", "summary": "ok", "details": {"leaf0_guard": "true"}}, "evm_bytecode_hex", {"leaf0_guard": True})
        expect_raises("details_wrong_type_bool_vs_int", vbc.validate_fixture_result, {"valid": True, "kind": "eip7997_factory_deploy_json", "summary": "ok", "details": {"initcode_bytes": True}}, "eip7997_factory_deploy_json", {"initcode_bytes": 1})
        expect_raises("details_wrong_value", vbc.validate_fixture_result, {"valid": True, "kind": "eip7997_factory_deploy_json", "summary": "ok", "details": {"derived_address": "0x000000000000000000000000000000000000dead"}}, "eip7997_factory_deploy_json", {"derived_address": "0x00009057c3716d5de8f80c9222b4a07950008483"})

        # 8. Pages public isolation negative controls
        p_extra = tmp / "p_extra"
        shutil.copytree(base, p_extra)
        (p_extra / "pages" / "public" / "leak.md").write_text("oops", encoding="utf-8")
        expect_raises("pages_extra_file", vbc.verify_static_embedded_wasm, p_extra)

        p_sub = tmp / "p_sub"
        shutil.copytree(base, p_sub)
        (p_sub / "pages" / "public" / "nested").mkdir()
        expect_raises("pages_extra_subdir", vbc.verify_static_embedded_wasm, p_sub)

        p_div = tmp / "p_div"
        shutil.copytree(base, p_div)
        (p_div / "pages" / "public" / "index.html").write_text("<html>divergent</html>", encoding="utf-8")
        expect_raises("pages_divergent_html", vbc.verify_static_embedded_wasm, p_div)

        symlink_tested = False
        if os.name != "nt":
            p_sym = tmp / "p_sym"
            shutil.copytree(base, p_sym)
            (p_sym / "pages" / "public" / "index.html").unlink()
            os.symlink("../../browser/studio.html", p_sym / "pages" / "public" / "index.html")
            expect_raises("pages_symlink_rejected", vbc.verify_static_embedded_wasm, p_sym)
            symlink_tested = True

        print(json.dumps({
            "corrupted_fixture_rejected": True,
            "modified_manifest_rejected": True,
            "invalid_ed25519_sig_rejected": sig_rejected if sig_rejected else "SKIPPED_NO_CRYPTOGRAPHY",
            "truncated_wasm32_rejected": True,
            "altered_expected_output_rejected": True,
            "unsupported_compiler_env_rejected": True,
            "structured_details_negative_controls": True,
            "pages_public_isolation_negative_controls": True,
            "pages_symlink_negative_control": symlink_tested if symlink_tested else "SKIPPED_WINDOWS",
            "verdict": "PASS",
        }, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
