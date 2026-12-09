# syntax=docker/dockerfile:1
#
# Container image for spf_check.py.
#
# Build:  docker build -t spf-check .
# Run:    docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
#             --user "$(id -u):$(id -g)" \
#             -v "$PWD/domains:/work/domains:ro" -v "$PWD/logs:/work/logs" \
#             spf-check -f domains/domains.txt
#
# Security notes:
#   * Base images are pinned by digest, so a changed or compromised tag can't slip in.
#     Update the digests on purpose (e.g. with Dependabot or Renovate).
#   * Python packages are pinned by version and hash (see requirements.txt).
#   * pip only runs in the build stage. The final image is distroless: no shell,
#     no package manager, no pip, so there is very little for an attacker to use.
#   * The script runs as an unprivileged user (UID 65532) and cannot modify its own files.

# ---------------------------------------------------------------- build stage
# Installs the dependencies. Nothing from this stage except the installed
# packages ends up in the final image.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build

WORKDIR /build
COPY requirements.txt .

# --require-hashes: refuse any package whose hash doesn't match requirements.txt
# --only-binary:    never run a package's setup code during install
# --no-deps:        only install what is listed (dnspython has no required dependencies)
RUN pip install --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps \
        --target /build/deps -r requirements.txt

# ---------------------------------------------------------------- final stage
# Distroless Debian 13 image with Python 3.13, running as the "nonroot" user.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:a776eb5b6be753e3b29c1c45ddb7c4f1c1f813c35089f9598686d2b3b2e984ec

LABEL org.opencontainers.image.title="spf-check" \
      org.opencontainers.image.description="Checks domains for secure SPF and DMARC records" \
      org.opencontainers.image.licenses="MIT"

# Print output immediately, don't try to write .pyc files, and find the installed packages.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/deps

# Files are owned by root and read-only for the runtime user.
COPY --from=build /build/deps /app/deps
COPY spf_check.py /app/

# Same layout as the project: domains/ and logs/ are mounted under /work, so
# "-f domains/domains.txt" and the default log directory ./logs work unchanged.
WORKDIR /work

# Run as the unprivileged "nonroot" user (numeric, so it works with runAsNonRoot checks).
USER 65532:65532

ENTRYPOINT ["/usr/bin/python3.13", "/app/spf_check.py"]
