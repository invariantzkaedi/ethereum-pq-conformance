# External Verification Request Draft (UNPUBLISHED — NOT SENT)

> **Status:** `UNPUBLISHED DRAFT — DO NOT SEND WITHOUT OWNER AUTHORIZATION`
> **Claim Boundary:** Do **not** classify owner-hosted runs or GitHub Actions CI under the owner's account as independent third-party reproduction (`INDEPENDENTLY_REPRODUCED: NOT_MET`).

---

## Draft Message

Looking for an independent sanity check on a small, zero-dependency EIP-8483 post-quantum registration conformance toolkit (`invariantzkaedi/ethereum-pq-conformance` `v1.0.0`), released under MIT / CC0-1.0.

It bundles stdlib Python and freestanding C99 implementations (compiles with standard GCC or Clang; no custom compiler required), pinned `execution-specs#4183` and `sys-asm#60` fixtures, and Ed25519-signed checksum manifests. If anyone on Linux, macOS (ARM64), or Windows has 60 seconds to download the `v1.0.0` release, verify its signatures/hashes, run `verifier/verify_cleanroom.py`, and reply with your OS/compiler output, it would establish the first independent off-host reproduction:

```bash
mkdir epqc-check && cd epqc-check
gh release download v1.0.0 --repo invariantzkaedi/ethereum-pq-conformance
sha256sum -c RELEASE_SHA256SUMS
tar -xzf ethereum-pq-conformance-v1.0.0.tar.gz
cd ethereum-pq-conformance-v1.0.0
python3 -m pip install --no-cache-dir cryptography==46.0.5
python3 -O -B verifier/verify_cleanroom.py --require-c-compiler --compilers gcc,clang --require-ed25519
python3 -O -B tests/test_verify_cleanroom_fail_closed.py
```

*(Note: Independent ZKAEDI research resource — not affiliated with or endorsed by the Ethereum Foundation, and no upstream EIP adoption is claimed.)*
