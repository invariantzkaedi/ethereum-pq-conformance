#!/usr/bin/env python3
"""Hosted 3-Engine Browser Cleanroom Qualification Runner (Chromium, Firefox, WebKit).

Verifies:
  1. Strict Pages isolation: `pages/public/` exists (non-symlink), contains strictly
     `index.html` and `.nojekyll` (0-byte), with zero symlinks or subdirectories.
  2. Static parity: `pages/public/index.html` is byte-identical to `browser/studio.html`,
     and base64-embedded WASM inside both decodes byte-identical to
     `browser/eip8483_conformance.wasm`.
  3. Live execution across Chromium, Firefox, and WebKit via Playwright:
     - Genuine embedded ZCC WASM32 instantiation (0 imports) and execution (mask == 511)
     - Strict offline execution (`context.set_offline(True)`) with external requests blocked
     - Independent pure-JS Keccak-256 / CREATE2 / EVM / PoP checks via typed `details` objects
     - Malformed/corrupted rejections (truncated WASM, invalid JSON, bad schema, >1 MiB fixture)
     - Receipt schema validation (`browser_receipt.v3`) + downloadable receipt event check
     - Desktop (1280x900) and Mobile (390x844) layout zero horizontal overflow check
     - Zero unexpected console or page errors

Zero `assert` statements for `python -O -B`.
"""
import argparse
import base64
import functools
import hashlib
import http.server
import json
import os
import re
import socketserver
import threading
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def fail(msg: str) -> None:
    raise RuntimeError(f"BROWSER_CLEANROOM_FAIL: {msg}")


def verify_pages_public_isolation(root: Path = ROOT_DIR) -> dict:
    pub_dir = root / "pages" / "public"
    if not pub_dir.exists() or pub_dir.is_symlink() or not pub_dir.is_dir():
        fail("pages/public directory missing or invalid (must be a regular directory)")

    entries = sorted(p.name for p in pub_dir.iterdir())
    for p in pub_dir.iterdir():
        if p.is_symlink():
            fail(f"Forbidden symlink inside pages/public: {p.name}")
        if p.is_dir():
            fail(f"Forbidden subdirectory inside pages/public: {p.name}")

    expected_entries = [".nojekyll", "index.html"]
    if entries != expected_entries:
        fail(f"pages/public contents must be strictly {expected_entries}, found {entries}")

    nj = pub_dir / ".nojekyll"
    if nj.stat().st_size != 0:
        fail(f"pages/public/.nojekyll must be 0 bytes, got {nj.stat().st_size}")

    studio_bytes = (root / "browser" / "studio.html").read_bytes()
    pub_bytes = (pub_dir / "index.html").read_bytes()
    if studio_bytes != pub_bytes:
        fail("pages/public/index.html is not byte-identical to browser/studio.html")

    return {
        "isolated_dir": "pages/public",
        "entries": entries,
        "studio_and_public_identical": True,
    }


def verify_static_embedded_wasm(root: Path = ROOT_DIR) -> dict:
    isolation = verify_pages_public_isolation(root)
    wasm_path = root / "browser" / "eip8483_conformance.wasm"
    if not wasm_path.is_file():
        fail("Missing browser/eip8483_conformance.wasm")
    wasm_bytes = wasm_path.read_bytes()
    wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()

    pages_info = {}
    for rel in ("browser/studio.html", "pages/public/index.html"):
        hp = root / rel
        if not hp.is_file():
            fail(f"Missing {rel}")
        text = hp.read_text(encoding="utf-8")
        m = re.search(r'const\s+PINNED_WASM_B64\s*=\s*"([A-Za-z0-9+/=]+)"', text)
        if not m:
            fail(f"PINNED_WASM_B64 not found in {rel}")
        decoded = base64.b64decode(m.group(1), validate=True)
        if decoded != wasm_bytes:
            fail(f"Embedded WASM bytes inside {rel} do not match browser/eip8483_conformance.wasm")
        m_sha = re.search(r'const\s+PINNED_WASM_SHA256\s*=\s*"([0-9a-f]{64})"', text)
        if not m_sha or m_sha.group(1) != wasm_sha:
            fail(f"PINNED_WASM_SHA256 mismatch inside {rel}")
        if "default-src 'none'" not in text or "connect-src 'none'" not in text:
            fail(f"Strict offline CSP missing inside {rel}")
        pages_info[rel] = {
            "html_bytes": hp.stat().st_size,
            "html_sha256": hashlib.sha256(hp.read_bytes()).hexdigest(),
            "embedded_wasm_bytes": len(decoded),
            "embedded_wasm_sha256": hashlib.sha256(decoded).hexdigest(),
        }
    return {
        "isolation": isolation,
        "wasm_bytes": len(wasm_bytes),
        "wasm_sha256": wasm_sha,
        "pages_verified": pages_info,
    }


def validate_fixture_result(fx: object, expected_kind: str, expected_details: dict) -> None:
    if not isinstance(fx, dict):
        fail(f"Fixture result must be an object, got {type(fx).__name__}")
    if fx.get("valid") is not True:
        fail(f"Fixture result valid != True: {fx}")
    if fx.get("kind") != expected_kind:
        fail(f"Fixture kind mismatch: {fx.get('kind')} != {expected_kind}")
    summary = fx.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        fail(f"Fixture summary must remain a non-empty string: {fx}")
    details = fx.get("details")
    if not isinstance(details, dict):
        fail(f"Fixture result missing structured 'details' dict: {fx}")
    for key, exp_val in expected_details.items():
        if key not in details:
            fail(f"Fixture details missing required field '{key}': {details}")
        act_val = details[key]
        if type(act_val) is not type(exp_val):
            fail(f"Fixture details['{key}'] type mismatch: {type(act_val).__name__} != {type(exp_val).__name__}")
        if act_val != exp_val:
            fail(f"Fixture details['{key}'] value mismatch: {act_val!r} != {exp_val!r}")


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


def validate_receipt_schema(receipt: dict, expected_c99: dict, wasm_sha: str) -> None:
    req_top = {
        "schema", "generated_at_utc", "scope_note", "provenance", "source",
        "wasm_bytes", "wasm_sha256", "pinned_wasm_sha256", "matches_pinned_wasm_sha256",
        "wasm_imports", "wasm_exports", "execution_ms", "output", "bit_checks",
        "local_fixture_inspection",
    }
    missing = req_top - set(receipt.keys())
    if missing:
        fail(f"Receipt missing keys: {sorted(missing)}")
    if receipt["schema"] != "ethereum-pq-conformance.browser_receipt.v3":
        fail(f"Unexpected receipt schema: {receipt['schema']}")
    if receipt["wasm_sha256"] != wasm_sha or not receipt["matches_pinned_wasm_sha256"]:
        fail("Receipt WASM SHA-256 mismatch")
    if receipt["wasm_imports"] != []:
        fail(f"Non-empty WASM imports in receipt: {receipt['wasm_imports']}")
    if receipt["output"] != expected_c99:
        fail(f"Receipt output mismatch: {receipt['output']} != {expected_c99}")
    bits = receipt["bit_checks"]
    if len(bits) != 9 or not all(b.get("pass") is True for b in bits):
        fail(f"Expected 9/9 bit checks passing, got {bits}")
    prov = receipt["provenance"]
    if prov.get("release_version") != "v1.1.0-rc.2" or not prov.get("zcc_commit"):
        fail(f"Missing release/ZCC provenance in receipt: {prov}")
    lfi = receipt["local_fixture_inspection"]
    if not isinstance(lfi, dict) or not isinstance(lfi.get("details"), dict):
        fail(f"Receipt local_fixture_inspection must contain structured details: {lfi}")


def run_browsers() -> dict:
    from playwright.sync_api import sync_playwright

    static_info = verify_static_embedded_wasm()
    expected = json.loads((ROOT_DIR / "expected_outputs.json").read_text(encoding="utf-8"))
    exp_c99 = expected["c99_expected_output"]
    exp_py = expected["standalone_python"]

    val_fx = (ROOT_DIR / "fixtures" / "validator_pq_registration_factory_deploy.json").read_text(encoding="utf-8")
    bld_fx = (ROOT_DIR / "fixtures" / "builder_pq_registration_factory_deploy.json").read_text(encoding="utf-8")
    hex_fx = (ROOT_DIR / "fixtures" / "sys_asm_60_validator_main.hex").read_text(encoding="utf-8")
    pop_fx = (ROOT_DIR / "fixtures" / "leanxmss_pop_chain_1.json").read_text(encoding="utf-8")
    bin_fx = list((ROOT_DIR / "fixtures" / "validator_pq_registration_request.bin").read_bytes())
    trunc_wasm = list((ROOT_DIR / "browser" / "eip8483_conformance.wasm").read_bytes()[:64])

    handler = functools.partial(QuietHandler, directory=str(ROOT_DIR))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    results = {"static": static_info, "engines": {}}
    try:
        with sync_playwright() as pw:
            for name, launcher in (("chromium", pw.chromium), ("firefox", pw.firefox), ("webkit", pw.webkit)):
                browser = launcher.launch(headless=True)
                try:
                    context = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
                    blocked_external = []

                    def handle_route(route):
                        url = route.request.url
                        if url.startswith(f"http://127.0.0.1:{port}/") or url.startswith("data:") or url.startswith("blob:"):
                            route.continue_()
                        else:
                            blocked_external.append(url)
                            route.abort()

                    context.route("**/*", handle_route)
                    page = context.new_page()
                    console_errors = []
                    page_errors = []
                    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                    page.on("pageerror", lambda err: page_errors.append(str(err)))

                    t_nav = time.perf_counter()
                    page.goto(f"http://127.0.0.1:{port}/browser/studio.html", wait_until="domcontentloaded")
                    page.wait_for_function("() => window.__APODEIXIS_STUDIO__ && window.__APODEIXIS_STUDIO__.getLastReceipt() !== null")
                    load_ms = round((time.perf_counter() - t_nav) * 1000.0, 2)

                    desk_overflow = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1")
                    if desk_overflow:
                        fail(f"{name}: horizontal overflow at desktop viewport 1280x900")

                    page.set_viewport_size({"width": 390, "height": 844})
                    mob_overflow = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1")
                    if mob_overflow:
                        fail(f"{name}: horizontal overflow at mobile viewport 390x844")
                    page.set_viewport_size({"width": 1280, "height": 900})

                    # Offline execution
                    context.set_offline(True)
                    offline_receipt = page.evaluate("async () => await window.__APODEIXIS_STUDIO__.runBundled()")
                    if offline_receipt["output"] != exp_c99:
                        fail(f"{name}: offline WASM output mismatch")

                    # Independent pure-JS Keccak-256 / CREATE2 / EVM / PoP checks via structured `details`
                    fx_val = page.evaluate("async (t) => await window.__APODEIXIS_STUDIO__.inspectFixtureText(t, 'validator_pq_registration_factory_deploy.json')", val_fx)
                    fx_bld = page.evaluate("async (t) => await window.__APODEIXIS_STUDIO__.inspectFixtureText(t, 'builder_pq_registration_factory_deploy.json')", bld_fx)
                    fx_hex = page.evaluate("async (t) => await window.__APODEIXIS_STUDIO__.inspectFixtureText(t, 'sys_asm_60_validator_main.hex')", hex_fx)
                    fx_pop = page.evaluate("async (t) => await window.__APODEIXIS_STUDIO__.inspectFixtureText(t, 'leanxmss_pop_chain_1.json')", pop_fx)
                    fx_bin = page.evaluate("async (b) => await window.__APODEIXIS_STUDIO__.inspectFixtureBytes(new Uint8Array(b), 'validator_pq_registration_request.bin')", bin_fx)

                    validate_fixture_result(fx_val, "eip7997_factory_deploy_json", {
                        "derived_address": exp_py["validator_addr"],
                        "initcode_bytes": 1099,
                        "leaf0_guard": False,
                    })
                    validate_fixture_result(fx_bld, "eip7997_factory_deploy_json", {
                        "derived_address": exp_py["builder_addr"],
                        "leaf0_guard": False,
                    })
                    validate_fixture_result(fx_hex, "evm_bytecode_hex", {
                        "raw_sha256": exp_py["sys_asm_60_devnet0_sha256"]["validator"],
                        "leaf0_guard": True,
                    })
                    validate_fixture_result(fx_pop, "leanxmss_pop_json", {
                        "proofs_count": 5,
                        "leaves_le": exp_py["leanxmss_pop_chain_1_leaves_le"],
                    })
                    validate_fixture_result(fx_bin, "evm_bytecode_bin", {
                        "runtime_bytes": len(bin_fx),
                        "raw_sha256": exp_py["eels_4183_sha256"]["validator_bin"],
                        "leaf0_guard": False,
                    })

                    # Malformed & corrupted input rejections
                    mal = page.evaluate(
                        """async (trunc) => {
                          let truncRejected = false;
                          try { await window.__APODEIXIS_STUDIO__.verifyWasmBytes(new Uint8Array(trunc), 'truncated.wasm'); } catch (_e) { truncRejected = true; }
                          let badJsonRejected = false;
                          try { await window.__APODEIXIS_STUDIO__.inspectFixtureText('{bad', 'bad.json'); } catch (_e) { badJsonRejected = true; }
                          let schemaRejected = false;
                          try { await window.__APODEIXIS_STUDIO__.inspectFixtureText('{"corrupt":1}', 'corrupt.json'); } catch (_e) { schemaRejected = true; }
                          let oversizeRejected = false;
                          try { await window.__APODEIXIS_STUDIO__.inspectFixtureBytes(new Uint8Array(1024 * 1024 + 16), 'big.bin'); } catch (_e) { oversizeRejected = true; }
                          return { truncRejected, badJsonRejected, schemaRejected, oversizeRejected };
                        }""",
                        trunc_wasm,
                    )
                    if not all(mal.values()):
                        fail(f"{name}: malformed input was not rejected: {mal}")

                    # Re-restore last fixture + receipt cleanly, validate DOM receipt preview & export download
                    page.evaluate("async (t) => await window.__APODEIXIS_STUDIO__.inspectFixtureText(t, 'validator_pq_registration_factory_deploy.json')", val_fx)
                    final_receipt = page.evaluate("async () => await window.__APODEIXIS_STUDIO__.runBundled()")
                    dom_receipt = json.loads(page.locator("#receipt-preview").inner_text())
                    validate_receipt_schema(dom_receipt, exp_c99, static_info["wasm_sha256"])

                    with page.expect_download() as dl_info:
                        page.click("#export-receipt-btn")
                    dl = dl_info.value
                    if dl.suggested_filename != "eip8483-browser-receipt.json":
                        fail(f"{name}: unexpected download filename {dl.suggested_filename}")

                    # Verify isolated pages/public/index.html identically
                    context.set_offline(False)
                    page_pg = context.new_page()
                    page_pg.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                    page_pg.on("pageerror", lambda err: page_errors.append(str(err)))
                    page_pg.goto(f"http://127.0.0.1:{port}/pages/public/index.html", wait_until="domcontentloaded")
                    page_pg.wait_for_function("() => window.__APODEIXIS_STUDIO__ && window.__APODEIXIS_STUDIO__.getLastReceipt() !== null")
                    pages_receipt = page_pg.evaluate("() => window.__APODEIXIS_STUDIO__.getLastReceipt()")
                    if pages_receipt["output"] != exp_c99 or pages_receipt["wasm_sha256"] != static_info["wasm_sha256"]:
                        fail(f"{name}: pages/public/index.html receipt mismatch")

                    if console_errors or page_errors or blocked_external:
                        fail(f"{name}: errors detected console={console_errors} page={page_errors} ext={blocked_external}")

                    results["engines"][name] = {
                        "version": browser.version,
                        "page_load_ms": load_ms,
                        "wasm_exec_ms": final_receipt["execution_ms"],
                        "offline_wasm_exec_ms": offline_receipt["execution_ms"],
                        "js_heap_used_bytes": final_receipt["js_heap_used_bytes"],
                        "desktop_overflow": desk_overflow,
                        "mobile_overflow": mob_overflow,
                        "output": final_receipt["output"],
                        "pure_js_structured_checks_matched": 5,
                        "malformed_rejections": mal,
                        "download_verified": dl.suggested_filename,
                        "pages_public_index_verified": True,
                        "console_errors": 0,
                        "page_errors": 0,
                        "blocked_external_requests": 0,
                        "verdict": "PASS",
                    }
                finally:
                    browser.close()
    finally:
        httpd.shutdown()
        httpd.server_close()

    results["verdict"] = "PASS"
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-static-only", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    if args.verify_static_only:
        res = verify_static_embedded_wasm()
    else:
        res = run_browsers()
    if args.out is not None:
        args.out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
