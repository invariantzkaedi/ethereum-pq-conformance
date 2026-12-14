# Release Notes — `v1.1.0-rc.2` (`PUBLICATION_CANDIDATE` on `feat/apodeixis-v1.1.0-rc2`)

> Preserves stable `v1.0.0` (`main` @ `abc7c8059b6c77d50583a41d35fe7fecf3165b24`) and prior prerelease `v1.1.0-rc.1` (`8e71239ab6e04edda5683587f323b5de18645fb2`) untouched.

## What Changed in `v1.1.0-rc.2`
- **Structured Machine-Readable Fixture Results (`browser/studio.html`, `ethereum-pq-conformance.browser_receipt.v3`):** Every local fixture inspection (`eip7997_factory_deploy_json`, `leanxmss_pop_json`, `evm_bytecode_hex`, `evm_bytecode_bin`) emits typed `details` fields alongside human-readable `summary` text. `scripts/verify_browser_cleanroom.py` asserts strictly on typed `details` values across Chromium, Firefox, and WebKit.
- **Dedicated Public Pages Directory (`pages/public/` + `.github/workflows/pages-deploy.yml`):** Isolates GitHub Pages artifacts exclusively to `pages/public/index.html` (byte-identical to `browser/studio.html`) and `pages/public/.nojekyll`, enforcing fail-closed isolation checks before upload with `0` documentation or workflow files exposed.
- **Responsive & Keyboard-Accessible Offline Studio:** Adds responsive mobile breakpoints (`@media (max-width: 640px)`), skip link, visible keyboard focus outlines, real `<button>` file triggers, and ARIA status regions while keeping strict zero-CDN/zero-network CSP.
- **Expanded Negative Controls (`tests/test_apodeixis_negative_controls.py`):** Verifies fail-closed rejection of missing/wrong-type/wrong-value `details` objects and `pages/public/` isolation violations (extra files, subdirectories, HTML divergence, symlinks).
