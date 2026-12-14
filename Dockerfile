FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc clang libc6-dev \
    && python3 -m pip install --no-cache-dir cryptography==46.0.5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 conformance \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash conformance

WORKDIR /workspace
COPY --chown=root:root . /workspace

RUN chmod -R a+rX /workspace

USER 10001:10001

CMD ["python3", "-O", "-B", "verifier/verify_cleanroom.py", "--require-c-compiler", "--compilers", "gcc,clang", "--require-ed25519"]
