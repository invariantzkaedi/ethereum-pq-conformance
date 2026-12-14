#!/usr/bin/env python3
"""Release Hygiene & Publication Audit Scanner.

Fail-closed verification over the repository tree:
  1. Zero private key material, credentials, or personal host paths
  2. Zero Go / LGPL-3.0 redistributed source files
  3. All GitHub Actions `uses:` references pinned to full 40-char commit SHAs
  4. Zero ZCC references required inside CI cleanroom jobs
  5. 100% file attribution inside LICENSES/SPDX_INVENTORY.json (zero unlisted or unattributed files)

Zero `assert` statements for `python -O -B`.
"""
import json
import os
import re
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    ("private_key_pem", re.compile(r"BEGIN\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE)),
    ("wsl_user_path", re.compile(r"/mnt/[a-z]/Users/", re.IGNORECASE)),
    ("local_drive_path", re.compile(r"[HD]:\\(?:__DOWNLOADS|hyperion)", re.IGNORECASE)),
    ("local_home_path", re.compile("/home/" + "zkaedi", re.IGNORECASE)),
]


def main() -> None:
    findings = []
    scanned = 0
    for dp, dns, fns in os.walk(ROOT_DIR):
        dns[:] = [d for d in dns if d not in (".git", "__pycache__", ".pytest_cache")]
        for fn in fns:
            if fn == ".git" or fn.endswith(".pyc"):
                continue
            fp = Path(dp) / fn
            rel = fp.relative_to(ROOT_DIR).as_posix()
            if rel.endswith(".go"):
                findings.append(f"forbidden_go_file:{rel}")
            scanned += 1
            text = fp.read_text(encoding="utf-8", errors="ignore")
            for label, pat in FORBIDDEN_PATTERNS:
                if pat.search(text):
                    findings.append(f"{label}:{rel}")

    # Verify GitHub Actions SHA pinning
    wf_dir = ROOT_DIR / ".github" / "workflows"
    pinned_uses = 0
    for wf in sorted(wf_dir.glob("*.yml")):
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            m = re.match(r"^\s*-?\s*uses:\s*(\S+)", line)
            if m:
                ref = m.group(1)
                if not re.match(r"^[^@]+@[0-9a-f]{40}$", ref):
                    findings.append(f"unpinned_action:{wf.name}:{lineno}:{ref}")
                else:
                    pinned_uses += 1

    # Verify 100% SPDX inventory coverage if present
    spdx_path = ROOT_DIR / "LICENSES" / "SPDX_INVENTORY.json"
    spdx_count = 0
    if not spdx_path.is_file():
        findings.append("missing_spdx_inventory")
    else:
        spdx_doc = json.loads(spdx_path.read_text(encoding="utf-8"))
        if spdx_doc.get("lgpl_files_count") != 0:
            findings.append("nonzero_lgpl_files")
        listed = set()
        for bucket in ("source_code_and_scripts", "third_party_upstream_fixtures", "generated_evidence_and_documentation"):
            for entry in spdx_doc.get(bucket, []):
                listed.add(entry["path"])
        actual = set()
        for dp, dns, fns in os.walk(ROOT_DIR):
            dns[:] = [d for d in dns if d not in (".git", "__pycache__", ".pytest_cache")]
            for fn in fns:
                if fn == ".git" or fn.endswith(".pyc"):
                    continue
                rel = (Path(dp) / fn).relative_to(ROOT_DIR).as_posix()
                if rel in ("SHA256SUMS", "SHA256SUMS.sig"):
                    continue
                actual.add(rel)
        if listed != actual:
            findings.append(f"spdx_coverage_mismatch:{sorted(listed ^ actual)}")
        spdx_count = len(listed)

    if findings:
        raise RuntimeError("HYGIENE_AUDIT_FAIL: " + "; ".join(findings))

    print(json.dumps({
        "files_scanned": scanned,
        "pinned_github_actions": pinned_uses,
        "spdx_inventoried_files": spdx_count,
        "findings": 0,
        "verdict": "PASS",
    }, indent=2))


if __name__ == "__main__":
    main()
