# syntax=docker/dockerfile:1
# Portable evidence environment: the same tool VERSIONS as env/rootfs.lock.json, assembled from pinned upstream sources that are checked
# before use, so any machine with docker and network access can build it (the locked image can only be rebuilt on the lock machine).
#   base image          ubuntu:24.04, pinned by digest
#   e2fsprogs 1.47.0    Ubuntu package 1.47.0-2.4~exp1ubuntu4.1 (the lock's exact version) from the dated snapshot.ubuntu.com archive; apt checks
#                       the archive's signed Release file
#   TSK, qpdf, ExifTool scripts/build_forensic_tools.sh: release tarballs by sha256, ExifTool by git commit plus the script's sha256
#   Python 3.13         python-build-standalone release 20261201, tarball sha256 as published in that release's SHA256SUMS
#   Pillow, reportlab, charset-normalizer   PyPI wheels, pip --require-hashes
# The binaries are compiled here, so their bytes differ from the lock machine's: this image reproduces the tool VERSIONS and the evidence
# outputs, not the locked files. It is not a security boundary.
#
# Optional build secret `extra_ca`: a PEM bundle that apt, curl, git and pip use INSTEAD of the system roots, per build command only (for a
# TLS-intercepting proxy). It is mounted as a BuildKit secret and never copied into any layer.
ARG BASE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

FROM ${BASE} AS apt-base
ARG SNAPSHOT=20261201T000000Z
ENV DEBIAN_FRONTEND=noninteractive
# 1. ca-certificates from the regular archive (plain HTTP, signature-checked by apt) only to reach the HTTPS snapshot; 2. everything else from the snapshot.
# mode=0444: apt fetches as the unprivileged _apt user; the bundle holds public CA certificates only. ca-opt prints the apt option that points TLS at the optional build secret for this one command; nothing is copied into the image.
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    apt-get update -q && apt-get install -y -q --no-install-recommends ca-certificates; \
    sed -i "s#^URIs: http://\(archive\|security\).ubuntu.com/ubuntu/\?#URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/#" /etc/apt/sources.list.d/ubuntu.sources; \
    grep -q "snapshot.ubuntu.com/ubuntu/${SNAPSHOT}" /etc/apt/sources.list.d/ubuntu.sources; \
    ! grep -q "archive.ubuntu.com\|security.ubuntu.com" /etc/apt/sources.list.d/ubuntu.sources; \
    printf '#!/bin/sh\n[ -s /run/secrets/extra_ca ] && echo "-o Acquire::https::CAInfo=/run/secrets/extra_ca" || true\n' > /usr/local/bin/ca-opt && chmod 755 /usr/local/bin/ca-opt; \
    apt-get $(ca-opt) update -q

FROM apt-base AS tools
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    apt-get $(ca-opt) install -y -q --no-install-recommends gcc g++ make curl git perl cmake libjpeg-dev zlib1g-dev xz-utils
COPY scripts/build_forensic_tools.sh /build/build_forensic_tools.sh
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    if [ -s /run/secrets/extra_ca ]; then export CURL_CA_BUNDLE=/run/secrets/extra_ca GIT_SSL_CAINFO=/run/secrets/extra_ca; fi; \
    PREFIX_ROOT=/opt/argus-tools TOOLS="tsk qpdf exiftool" /build/build_forensic_tools.sh
ARG PY_URL=https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18+20261201-x86_64-unknown-linux-gnu-install_only.tar.gz
ARG PY_SHA256=74476ed07c13f985dec8d55715c71154c1b2e88c9bcd0ef3c3ed39e8e14fef0c
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    if [ -s /run/secrets/extra_ca ]; then export CURL_CA_BUNDLE=/run/secrets/extra_ca; fi; curl -fsSL -o /tmp/python.tgz "$PY_URL"; echo "$PY_SHA256  /tmp/python.tgz" | sha256sum -c -; \
    mkdir -p /opt && tar -xzf /tmp/python.tgz -C /opt && rm /tmp/python.tgz && /opt/python/bin/python3 -c "import sys; assert sys.version_info[:2] == (3, 13)"
COPY env/portable/requirements.txt /build/requirements.txt
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    if [ -s /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    /opt/python/bin/python3 -m pip install -q --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /build/requirements.txt

FROM apt-base AS final
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 set -eu; \
    apt-get $(ca-opt) install -y -q --no-install-recommends e2fsprogs=1.47.0-2.4~exp1ubuntu4.1 git perl openssl util-linux && \
    rm -rf /var/lib/apt/lists/* /usr/local/bin/ca-opt
COPY --from=tools /opt/argus-tools /opt/argus-tools
COPY --from=tools /opt/python /opt/python
ENV PATH=/opt/argus-tools/tsk-4.14.0/bin:/opt/argus-tools/qpdf-11.9.0/bin:/opt/argus-tools/exiftool-13.59:/opt/python/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
# Fail the build unless every tracked tool reports the version the evidence records.
RUN set -eu; fls -V | grep -qx "The Sleuth Kit ver 4.14.0"; mmls -V | grep -qx "The Sleuth Kit ver 4.14.0"; \
    qpdf --version | head -1 | grep -qx "qpdf version 11.9.0"; [ "$(exiftool -ver)" = "13.59" ]; \
    mke2fs -V 2>&1 | head -1 | grep -q "^mke2fs 1.47.0 "; debugfs -V 2>&1 | head -1 | grep -q "^debugfs 1.47.0 "; \
    python3 -c "import PIL, reportlab, charset_normalizer, sys; assert sys.version_info[:2] == (3, 13)"
WORKDIR /work
