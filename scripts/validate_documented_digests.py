#!/usr/bin/env python3
"""Automated SHA-256 Digest Consistency Validator for Documentation & Manifests.

Extracts every 64-character lowercase hex string from one or more markdown/JSON files,
checks known artifact digest expectations, and fails closed if any malformed hex digest
(e.g. 65-66 hex char runs) or mismatched expected artifact hash is detected.

Zero `assert` statements for `python -O -B`.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", type=Path, required=True)
    ap.add_argument("--dist-dir", type=Path, required=True)
    ap.add_argument("--dossier", type=Path, default=None)
    ap.add_argument("--version", default="v1.1.0-rc.2")
    ap.add_argument("--sums-name", default="RC2_SHA256SUMS")
    args = ap.parse_args()

    repo = args.repo_root.resolve()
    dist = args.dist_dir.resolve()
    ver = args.version

    wasm = repo / "browser" / "eip8483_conformance.wasm"
    tgz_name = f"ethereum-pq-conformance-{ver}.tar.gz"
    zip_name = f"ethereum-pq-conformance-{ver}.zip"
    tgz = dist / tgz_name
    zipf = dist / zip_name
    sums_path = dist / args.sums_name
    sums_txt = sums_path.read_text(encoding="utf-8")
    repo_sums = (repo / "SHA256SUMS").read_text(encoding="utf-8")

    expected = {
        "wasm": sha256_file(wasm),
        "tar.gz": sha256_file(tgz),
        "zip": sha256_file(zipf),
        "ed25519_public.pem": sha256_file(repo / "verifier" / "ed25519_public.pem"),
    }

    # Check 64-char format and manifest consistency
    for k, h in expected.items():
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            raise RuntimeError(f"Invalid digest format for {k}: {h}")
    if f"{expected['wasm']}  browser/eip8483_conformance.wasm" not in repo_sums:
        raise RuntimeError("WASM SHA-256 missing or mismatched in repo SHA256SUMS")
    if f"{expected['tar.gz']}  {tgz_name}" not in sums_txt:
        raise RuntimeError(f"tar.gz SHA-256 missing or mismatched in {args.sums_name}")
    if f"{expected['zip']}  {zip_name}" not in sums_txt:
        raise RuntimeError(f"zip SHA-256 missing or mismatched in {args.sums_name}")

    # Scan dossier/files for suspicious >64-char hex strings or mismatched artifact hashes
    overlong_hex = []
    files_to_scan = [
        sums_path,
        repo / "evidence" / "g02_zcc_wasm32_receipt.json",
        repo / "pages" / "PAGES_STAGING_REVIEW.md",
    ]
    if args.dossier is not None:
        files_to_scan.append(args.dossier)

    for fp in files_to_scan:
        txt = fp.read_text(encoding="utf-8")
        # Ignore 0x-prefixed 32B hashes? 0x+64 = 66 chars after stripping 0x -> match bare hex >=65 chars
        for m in re.finditer(r"(?<![0-9a-fA-Fx])[0-9a-fA-F]{65,}(?![0-9a-fA-F])", txt):
            overlong_hex.append(f"{fp.name}:{m.group(0)}")
        if expected["wasm"] not in txt and fp.name in ("PAGES_STAGING_REVIEW.md", "g02_zcc_wasm32_receipt.json"):
            raise RuntimeError(f"Expected WASM SHA-256 missing in {fp.name}")

    if args.dossier is not None:
        dtxt = args.dossier.read_text(encoding="utf-8")
        for label, h in expected.items():
            if h not in dtxt:
                raise RuntimeError(f"Documented digest for {label} ({h}) missing in dossier!")

    if overlong_hex:
        raise RuntimeError(f"Malformed >64-char hex strings detected: {overlong_hex}")

    print(json.dumps({"validated_digests": expected, "overlong_hex_count": 0, "verdict": "PASS"}, indent=2))


if __name__ == "__main__":
    main()
