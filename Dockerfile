# One image, three roles. Pick the command: API (default), worker, or scheduler.
# Contains Semgrep, Gitleaks, Trivy/OSV offline databases, Checkov and OWASP ZAP so engines can run.
# Pin Debian Bookworm: python:3.12-slim now tracks Trixie, which no longer ships Java 17.
FROM python:3.12-slim-bookworm

ARG SEMGREP_VERSION=1.190.0
ARG GITLEAKS_VERSION=8.24.2
ARG TRIVY_VERSION=0.77.0
ARG OSV_SCANNER_VERSION=2.8.1
ARG CHECKOV_VERSION=3.4.18
ARG ZAP_VERSION=2.17.1
ARG ZIZMOR_VERSION=1.33.1

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates openjdk-17-jre-headless \
 && rm -rf /var/lib/apt/lists/*

# Pinned release binaries, verified against the publisher's checksums.
RUN set -eux; cd /tmp; \
    G="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    curl -sSfL -o "$G" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/$G"; \
    curl -sSfL -o g.sums "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    grep " $G\$" g.sums | sha256sum --check -; \
    tar xzf "$G" -C /usr/local/bin gitleaks; \
    T="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    curl -sSfL -o "$T" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$T"; \
    curl -sSfL -o t.sums "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " $T\$" t.sums | sha256sum --check -; \
    tar xzf "$T" -C /usr/local/bin trivy; \
    O="osv-scanner_linux_amd64"; \
    curl -sSfL -o "$O" "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/$O"; \
    curl -sSfL -o o.sums "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_SHA256SUMS"; \
    grep " $O\$" o.sums | sha256sum --check -; \
    install -m 0755 "$O" /usr/local/bin/osv-scanner; \
    ZM="zizmor-x86_64-unknown-linux-gnu.tar.gz"; \
    curl -sSfL -o "$ZM" "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/$ZM"; \
    echo "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43  $ZM" | sha256sum --check -; \
    mkdir -p /tmp/zizmor; tar xzf "$ZM" -C /tmp/zizmor; \
    ZIZMOR_BIN="$(find /tmp/zizmor -type f -name zizmor -print -quit)"; \
    test -n "$ZIZMOR_BIN"; install -m 0755 "$ZIZMOR_BIN" /usr/local/bin/zizmor; \
    Z="ZAP_${ZAP_VERSION}_Linux.tar.gz"; \
    curl -sSfL -o zap.tgz "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/$Z"; \
    echo "422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58  zap.tgz" | sha256sum --check -; \
    mkdir -p /opt/zap; tar xzf zap.tgz -C /opt/zap --strip-components=1; \
    ZAP_LAUNCHER="$(find /opt/zap -type f -name zap.sh -print -quit)"; \
    test -n "$ZAP_LAUNCHER"; printf '#!/bin/sh\nexec "%s" "$@"\n' "$ZAP_LAUNCHER" > /usr/local/bin/zap.sh; chmod 0755 /usr/local/bin/zap.sh; \
    rm -rf /tmp/*

RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" "checkov==${CHECKOV_VERSION}"

# Opengrep (LGPL-2.1) runs the local rules with cross-function taint analysis.
RUN curl -sSfL -o /usr/local/bin/opengrep https://github.com/opengrep/opengrep/releases/download/v1.30.0/opengrep_manylinux_x86 \
 && echo "35779bdd72e92129c8df2a77f0c55e8c08356801ea92591ef32108d6b28d564c  /usr/local/bin/opengrep" | sha256sum --check - \
 && chmod 0755 /usr/local/bin/opengrep
ENV GREPURPL_SAST_BINARY=opengrep

# GuardDog has its own dependency pins: keep it in a separate environment.
RUN python -m venv /opt/guarddog && /opt/guarddog/bin/pip install --no-cache-dir "guarddog==3.2.0"
ENV GREPURPL_GUARDDOG_BINARY=/opt/guarddog/bin/guarddog

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY rules ./rules
COPY examples/vulnerable-demo ./examples/vulnerable-demo
RUN pip install --no-cache-dir ".[server]"

# Offline vulnerability database for Trivy. The worker rejects databases older than
# 72 hours or past NextUpdate. Rebuild/refresh the cache at least every 72 hours:
# trivy image --download-db-only --cache-dir /opt/trivy-cache
ENV CERBERE_TRIVY_CACHE_DIR=/opt/trivy-cache
ENV GREPURPL_OSV_CACHE_DIR=/opt/osv-db
ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/osv-db
ARG TRIVY_DB_WINDOW=manual
RUN set -eu; \
    echo "Trivy DB window: $TRIVY_DB_WINDOW"; \
    trivy image --download-db-only --cache-dir "$CERBERE_TRIVY_CACHE_DIR"; \
    mkdir -p "$GREPURPL_OSV_CACHE_DIR" /tmp/osv-seed; \
    printf 'pip==25.0.1\n' > /tmp/osv-seed/requirements.txt; \
    osv_status=0; \
    osv-scanner --offline-vulnerabilities --download-offline-databases /tmp/osv-seed || osv_status=$?; \
    if [ "$osv_status" -gt 1 ]; then exit "$osv_status"; fi; \
    rm -rf /tmp/osv-seed

RUN useradd --create-home app \
 && mkdir -p /data/uploads \
 && chown -R app /opt/trivy-cache /opt/osv-db /opt/zap /data/uploads
USER app

EXPOSE 8000
CMD ["uvicorn", "--factory", "cerbere_flow.server:create_app_from_env", "--host", "0.0.0.0", "--port", "8000"]