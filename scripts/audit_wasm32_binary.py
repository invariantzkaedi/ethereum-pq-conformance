#!/usr/bin/env python3
"""Freestanding WebAssembly (.wasm) LEB128 Binary & Import/Export Auditor.

Parses WASM magic, version, and all section headers strictly fail-closed:
  - Rejects truncated sections, trailing garbage, malformed LEB128 integers, or non-v1 headers
  - Enumerates exact imports and exports
  - Supports --require-zero-imports and expected export checks

Zero `assert` statements for `python -O -B`.
"""
import argparse
import hashlib
import json
from pathlib import Path

SECTION_NAMES = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "datacount",
}
EXPORT_KINDS = {0: "func", 1: "table", 2: "memory", 3: "global"}


def fail(msg: str) -> None:
    raise RuntimeError(f"WASM32_AUDIT_FAIL: {msg}")


def read_uleb128(data: bytes, pos: int, end: int) -> tuple:
    val = 0
    shift = 0
    for _ in range(5):
        if pos >= end:
            fail("Unexpected EOF inside uleb128")
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    fail("Overlong uleb128 (>5 bytes)")
    return 0, pos


def read_name(data: bytes, pos: int, end: int) -> tuple:
    length, pos = read_uleb128(data, pos, end)
    if pos + length > end:
        fail("Name overflows section bounds")
    raw = data[pos : pos + length]
    try:
        return raw.decode("utf-8"), pos + length
    except UnicodeDecodeError:
        fail("Non-UTF-8 identifier name in WASM binary")
    return "", pos


def skip_limits(data: bytes, pos: int, end: int) -> int:
    if pos >= end:
        fail("EOF reading limits")
    flags = data[pos]
    pos += 1
    _, pos = read_uleb128(data, pos, end)
    if flags & 0x01:
        _, pos = read_uleb128(data, pos, end)
    return pos


def parse_imports(sec: bytes) -> list:
    pos, end = 0, len(sec)
    count, pos = read_uleb128(sec, pos, end)
    items = []
    for _ in range(count):
        mod, pos = read_name(sec, pos, end)
        field, pos = read_name(sec, pos, end)
        if pos >= end:
            fail("EOF reading import kind")
        kind = sec[pos]
        pos += 1
        if kind == 0:
            _, pos = read_uleb128(sec, pos, end)
        elif kind == 1:
            if pos >= end:
                fail("EOF reading table reftype")
            pos = skip_limits(sec, pos + 1, end)
        elif kind == 2:
            pos = skip_limits(sec, pos, end)
        elif kind == 3:
            if pos + 2 > end:
                fail("EOF reading global type")
            pos += 2
        else:
            fail(f"Unknown import kind: {kind}")
        items.append({"module": mod, "name": field, "kind": EXPORT_KINDS.get(kind, str(kind))})
    if pos != end:
        fail("Trailing bytes inside import section")
    return items


def parse_exports(sec: bytes) -> list:
    pos, end = 0, len(sec)
    count, pos = read_uleb128(sec, pos, end)
    items = []
    for _ in range(count):
        name, pos = read_name(sec, pos, end)
        if pos >= end:
            fail("EOF reading export kind")
        kind = sec[pos]
        pos += 1
        idx, pos = read_uleb128(sec, pos, end)
        if kind not in EXPORT_KINDS:
            fail(f"Unknown export kind: {kind}")
        items.append({"name": name, "kind": EXPORT_KINDS[kind], "index": idx})
    if pos != end:
        fail("Trailing bytes inside export section")
    return items


def audit_wasm(path: Path, require_zero_imports: bool, required_exports: list) -> dict:
    if not path.is_file():
        fail(f"Missing WASM file: {path}")
    data = path.read_bytes()
    if len(data) < 8:
        fail(f"WASM binary too short ({len(data)} bytes)")
    if data[:4] != b"\x00asm":
        fail("Invalid WASM magic header (expected \\0asm)")
    version = int.from_bytes(data[4:8], "little")
    if version != 1:
        fail(f"Unsupported WASM version: {version}")

    pos, total = 8, len(data)
    sections = []
    imports = []
    exports = []
    last_non_custom = 0
    while pos < total:
        sec_id = data[pos]
        pos += 1
        if sec_id not in SECTION_NAMES:
            fail(f"Unknown WASM section id: {sec_id}")
        if sec_id != 0:
            if sec_id <= last_non_custom:
                fail(f"Out-of-order or duplicate WASM section id: {sec_id}")
            last_non_custom = sec_id
        sec_len, pos = read_uleb128(data, pos, total)
        if pos + sec_len > total:
            fail(f"Truncated WASM section id={sec_id}: declared {sec_len} bytes, remaining {total - pos}")
        sec_bytes = data[pos : pos + sec_len]
        pos += sec_len
        sections.append({"id": sec_id, "name": SECTION_NAMES[sec_id], "bytes": sec_len})
        if sec_id == 2:
            imports = parse_imports(sec_bytes)
        elif sec_id == 7:
            exports = parse_exports(sec_bytes)

    if require_zero_imports and imports:
        fail(f"Unexpected WASM imports detected: {imports}")

    export_names = {e["name"] for e in exports}
    for req in required_exports:
        if req not in export_names:
            fail(f"Required WASM export missing: {req}")

    return {
        "file": path.name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": version,
        "section_count": len(sections),
        "sections": sections,
        "import_count": len(imports),
        "imports": imports,
        "export_count": len(exports),
        "exports": exports,
        "verdict": "PASS",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("wasm_path", type=Path)
    ap.add_argument("--require-zero-imports", action="store_true")
    ap.add_argument(
        "--require-exports",
        default="memory,run_eip8483_conformance_suite,get_val_addr_ptr,get_bld_addr_ptr,get_suite_digest_ptr",
    )
    args = ap.parse_args()
    req_exports = [x.strip() for x in args.require_exports.split(",") if x.strip()]
    res = audit_wasm(args.wasm_path, args.require_zero_imports, req_exports)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
