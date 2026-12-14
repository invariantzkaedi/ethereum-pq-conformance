# Release Notes — `v1.1.0-rc.1` (`PUBLICATION_CANDIDATE` on `feat/apodeixis-v1.1.0-rc1`)

> Preserves published `v1.0.0` (`main` @ `abc7c8059b6c77d50583a41d35fe7fecf3165b24`) untouched.

## What Is Added in `v1.1.0-rc.1`
- **Offline Browser Verification Studio (`browser/studio.html` + `browser/eip8483_conformance.wasm`):** Self-contained zero-CDN/zero-network application executing the compiled freestanding ZCC WASM32 binary (`13,301` B, `0` imports, deterministic SHA-256 `8b2c5e34fcb84ca5e29acab86becedc17f16e16407dbce85dc510266ae44f87a`), pure-JS Keccak-256 / CREATE2 local fixture verification, malformed input rejection, provenance panel, and `browser_receipt.v2` JSON receipt export. Verified across Chromium, Firefox, and WebKit (`evidence/g05_browser_qualification.json` + hosted `browser-cleanroom` job via `scripts/verify_browser_cleanroom.py`).
- **GitHub Pages Staging (HELD for Owner Review):** `pages/index.html` (byte-identical to `browser/studio.html`), `pages/.nojekyll`, `pages/pages-deploy-staged.yml`, and `pages/PAGES_STAGING_REVIEW.md` staged outside `.github/workflows/` (no live Pages deployment enabled).
- **Automated Digest Reconciliation:** `scripts/validate_documented_digests.py` validates every documented 64-hex SHA-256 digest against source artifacts and signed manifests.
- **macOS ARM64 Hosted CI Job (`macos-arm64-cleanroom`):** Native Apple Silicon verification (`uname -m == arm64`, `sysctl.proc_translated != 1`, Apple Clang, Ed25519, fail-closed & G09 negative controls).
- **Digest-Pinned Non-Root Container (`Dockerfile` & `CONTAINER.md`):** Reproducible Debian Bookworm container pinned to `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`, running as non-root `UID 10001` with offline `--network none` verification in CI.
- **WASM32 Binary Auditor & Extended Negative Controls:** `scripts/audit_wasm32_binary.py` and `tests/test_apodeixis_negative_controls.py` testing corrupted fixtures, altered manifests, invalid Ed25519 signatures, truncated WASM modules, altered expected outputs, and missing required compilers.
- **Unpublished External Verification Request Draft:** `docs/EXTERNAL_VERIFICATION_REQUEST_DRAFT.md` (not sent).
