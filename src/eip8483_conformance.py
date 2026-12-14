#!/usr/bin/env python3
"""Minimal standalone EIP-8483 differential conformance verifier (stdlib-only).

Reads pinned MIT / CC0-1.0 fixtures exclusively relative to `../fixtures`.
Zero `assert` statements so behavior is identical under `python -O -B`.
"""
import hashlib
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "fixtures"


def fail(msg: str) -> None:
    raise RuntimeError(f"EIP8483_CONFORMANCE_FAIL: {msg}")


_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_RHO = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)
_KECCAK_PI = (0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4)
_M64 = 0xFFFFFFFFFFFFFFFF


def _rot64(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _M64


def _keccak_f1600(s: list) -> None:
    for rc in _KECCAK_RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            s[i] ^= d[i % 5]
        b = [0] * 25
        for i in range(25):
            b[_KECCAK_PI[i]] = _rot64(s[i], _KECCAK_RHO[i])
        for y in range(0, 25, 5):
            for x in range(5):
                s[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)])
        s[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while (len(padded) % rate) != (rate - 1):
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(17):
            state[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def create2_raw(factory_hex: str, salt_hex: str, initcode: bytes) -> str:
    factory = bytes.fromhex(factory_hex.removeprefix("0x"))
    salt = bytes.fromhex(salt_hex.removeprefix("0x"))
    return "0x" + keccak256(b"\xff" + factory + salt + keccak256(initcode))[12:].hex()


def scan_pushes(code: bytes) -> list:
    ops, pc = [], 0
    while pc < len(code):
        op = code[pc]
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            ops.append((pc, op, code[pc + 1 : pc + 1 + n]))
            pc += 1 + n
        else:
            ops.append((pc, op, b""))
            pc += 1
    return ops


def has_leaf0_guard(code: bytes) -> bool:
    ops = scan_pushes(code)
    for i in range(len(ops) - 3):
        _, op0, _ = ops[i]
        if (
            op0 == 0x60
            and ops[i + 1][1] == 0x35
            and ops[i + 2][1] == 0x60
            and ops[i + 2][2] == b"\xe0"
            and ops[i + 3][1] == 0x1C
        ):
            return True
    return False


def _load_hex_bytes(path: Path) -> bytes:
    raw = path.read_text(encoding="utf-8").strip().removeprefix("0x")
    return bytes.fromhex(raw)


def run_checks() -> dict:
    eels_val = (FIXTURES_DIR / "validator_pq_registration_request.bin").read_bytes()
    eels_bld = (FIXTURES_DIR / "builder_pq_registration_request.bin").read_bytes()
    vd = json.loads((FIXTURES_DIR / "validator_pq_registration_factory_deploy.json").read_text(encoding="utf-8"))
    bd = json.loads((FIXTURES_DIR / "builder_pq_registration_factory_deploy.json").read_text(encoding="utf-8"))
    pop = json.loads((FIXTURES_DIR / "leanxmss_pop_chain_1.json").read_text(encoding="utf-8"))

    # Devnet-0 bytecode from MIT-licensed ethereum/sys-asm#60@e00c527 (proven byte-identical to go-ethereum#36363)
    dev0_val = _load_hex_bytes(FIXTURES_DIR / "sys_asm_60_validator_main.hex")
    dev0_bld = _load_hex_bytes(FIXTURES_DIR / "sys_asm_60_builder_main.hex")

    v_init = bytes.fromhex(vd["initcode"].removeprefix("0x"))
    b_init = bytes.fromhex(bd["initcode"].removeprefix("0x"))
    if v_init[10:] != eels_val or b_init[10:] != eels_bld:
        fail("initcode[10:] runtime mismatch")

    val_addr = create2_raw(vd["factory"], vd["salt"], v_init)
    bld_addr = create2_raw(bd["factory"], bd["salt"], b_init)
    if val_addr != "0x00009057c3716d5de8f80c9222b4a07950008483":
        fail(f"val_addr mismatch: {val_addr}")
    if bld_addr != "0x0000dc6522e0ee0a3de46bcc39423fd2eb0b8483":
        fail(f"bld_addr mismatch: {bld_addr}")

    if not has_leaf0_guard(dev0_val) or not has_leaf0_guard(dev0_bld):
        fail("expected devnet-0 leaf-0 guard in sys-asm#60 (Geth #36363 equivalent)")
    if has_leaf0_guard(eels_val) or has_leaf0_guard(eels_bld):
        fail("unexpected leaf-0 guard in EELS #4183 (devnet-1)")

    leaves = [hex(int.from_bytes(bytes.fromhex(p["signature"][2:10]), "little")) for p in pop["proofs"]]
    expected_leaves = ["0x0", "0xa5c37e19", "0xffffffff", "0x6ae60bcd", "0x9b226a10"]
    if leaves != expected_leaves:
        fail(f"leanxmss_pop_chain_1 leaf mismatch: {leaves}")

    return {
        "validator_addr": val_addr,
        "builder_addr": bld_addr,
        "eels_4183_sha256": {
            "validator_bin": hashlib.sha256(eels_val).hexdigest(),
            "builder_bin": hashlib.sha256(eels_bld).hexdigest(),
        },
        "sys_asm_60_devnet0_sha256": {
            "validator": hashlib.sha256(dev0_val).hexdigest(),
            "builder": hashlib.sha256(dev0_bld).hexdigest(),
        },
        "leanxmss_pop_chain_1_leaves_le": leaves,
        "pass": True,
    }


if __name__ == "__main__":
    print(json.dumps(run_checks(), indent=2))
