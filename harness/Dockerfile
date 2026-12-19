# Build with an immutable Python base image, e.g.
# --build-arg PYTHON_BASE_IMAGE=python:3.12-slim@sha256:<verified-digest>
ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cerbere
COPY cerbere_harness.py /cerbere-harness
RUN chmod 0555 /cerbere-harness
USER 65532:65532
ENTRYPOINT ["/cerbere-harness"]
