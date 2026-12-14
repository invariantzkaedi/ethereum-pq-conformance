# Explicit Scope & Limitations

1. **Local Host Qualification != Hosted CI != Independent Third-Party Reproduction:**
   - Pre-release local runs executed on one operator-controlled Windows 11 x86_64 + WSL2 Ubuntu x86_64 machine (`LOCAL_QUALIFIED: MET`, `PUBLICATION_CANDIDATE: MET`).
   - GitHub Actions runs on `ubuntu-latest` and `windows-latest` (`HOSTED_CI_REPRODUCED`) demonstrate off-host execution once triggered after owner release approval, and still remain distinct from **independent third-party attestation** (`INDEPENDENTLY_REPRODUCED: NOT_MET`).
2. **Native Windows vs. WSL Tool Coverage:**
   - On the operator's native Windows host, Python `3.12.10`, `SHA256SUMS`, Foundry `cast 1.9.0`, and optional `zcc` Win64/WASM32 executed natively, while native Windows GCC/Clang and Ed25519 `cryptography` were absent locally (executed locally under WSL2 Ubuntu and configured for mandatory execution on `windows-latest` CI).
3. **Bounded Protocol & Cryptographic Scope:**
   - The standalone C99 and Python harnesses verify deterministic EIP-7997 CREATE2 deployment addresses, runtime initcode prefixes, devnet-0 vs. devnet-1 bytecode opcode invariants, EIP-7685 wire framing, `leanxmss_pop_chain_1` little-endian leaf indices, and a bounded CL `#5990` slot model. They do **not** replace full EVM or beacon-chain execution suites.
4. **Upstream Specifications Are Active Drafts:**
   - All referenced PRs and commits (`execution-specs#4183`, `sys-asm#60`, `sys-asm#62`, `consensus-specs#5990`, `go-ethereum#36363`, `go-ethereum#36376`, `EIPs#12861`, `EIPs#12902`) represent draft specifications and implementation commits pinned at explicit hashes in `fixtures/pinned_revisions.json`.
   - Upstream adoption is `NOT_MET`. Zero Ethereum upstream modifications are claimed or authorized.
5. **Untested Architectures / OS:**
   - macOS and ARM64 hosts have not been locally tested.
