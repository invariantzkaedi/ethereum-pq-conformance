# Container Reproduction (`Dockerfile`)

## Base Image & Supported Architectures

- **Pinned Base Image:** `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`
- **Multi-Architecture Manifest Platforms:** `linux/amd64`, `linux/arm64` (plus upstream Debian ports)
- **Installed Compilers & Packages:** Debian Bookworm `gcc`, `clang`, `libc6-dev`, and pinned `cryptography==46.0.5`
- **Non-Root Execution User:** `UID 10001` / `GID 10001` (`conformance`), `/workspace` read-only permissions for non-root execution
- **ZCC Required:** None (`0` proprietary dependencies)

## Offline Cleanroom Build & Run

```bash
docker build -t ethereum-pq-conformance:v1.1.0-rc.1 .
docker run --rm --network none --entrypoint id ethereum-pq-conformance:v1.1.0-rc.1 -u
docker run --rm --network none ethereum-pq-conformance:v1.1.0-rc.1
docker run --rm --network none ethereum-pq-conformance:v1.1.0-rc.1 \
  python3 -O -B tests/test_apodeixis_negative_controls.py
docker run --rm --network none ethereum-pq-conformance:v1.1.0-rc.1 \
  python3 -O -B scripts/audit_wasm32_binary.py browser/eip8483_conformance.wasm --require-zero-imports
```
