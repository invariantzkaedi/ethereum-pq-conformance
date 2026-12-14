# GitHub Pages Staging Preview (`HOLD`)

- **Public Deployment Status:** **`HOLD`** *(staged under `pages/` only; not active inside `.github/workflows/`, GitHub Pages not enabled).*
- **Staged Entry Page:** `pages/index.html` (byte-for-byte identical to `browser/studio.html`, verified by `scripts/verify_browser_cleanroom.py --verify-static-only`)
- **Jekyll Bypass:** `pages/.nojekyll`
- **Staged Deployment Workflow:** `pages/pages-deploy-staged.yml` (`workflow_dispatch` only, 40-char SHA-pinned `configure-pages`, `upload-pages-artifact`, `deploy-pages`, HTTPS enforced)
- **Embedded WASM32 Binary:** `browser/eip8483_conformance.wasm` (`13,301` bytes, `0` imports, SHA-256 `8b2c5e34fcb84ca5e29acab86becedc17f16e16407dbce85dc510266ae44f87a`)
- **Included Provenance & Controls:** Release version & commit references, ZCC compiler SHA-256 & git commit, downloadable JSON receipt (`ethereum-pq-conformance.browser_receipt.v2`), source & release links, strict CSP (`default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'none'`), zero CDN/telemetry/wallet/RPC, and independent ZKAEDI research disclaimer.
