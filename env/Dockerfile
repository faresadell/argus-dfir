# Evidence environment of ARGUS DFIR (Phase 21). Built OFFLINE from the deterministic rootfs.tar made by env/build_rootfs.py; nothing is pulled.
# Build only through scripts/repro_env.sh, which first checks rootfs.tar against env/rootfs.lock.json.
FROM scratch
ADD rootfs.tar /
ARG ROOTFS_SHA256
LABEL org.argus.rootfs-sha256=$ROOTFS_SHA256
ENV PATH=/usr/bin:/usr/sbin:/opt/tsk/bin HOME=/tmp LANG=C TZ=UTC PYTHONDONTWRITEBYTECODE=1 \
    ARGUS_EXIFTOOL_PATH=/opt/exiftool/exiftool ARGUS_FLS_PATH=/opt/tsk/bin/fls ARGUS_MMLS_PATH=/opt/tsk/bin/mmls \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=*
WORKDIR /work
