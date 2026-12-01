#!/usr/bin/env bash
# Build the pinned forensic tools from source into $PREFIX_ROOT (default /opt/argus-tools). No network beyond the two pinned sources; nothing is installed system-wide.
# These are the exact configure lines used for the validated build. Needs: gcc make autoconf automake libtool pkg-config bison git curl (no flex needed for these versions).
set -euo pipefail
ROOT="${PREFIX_ROOT:-/opt/argus-tools}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

TSK_VER=4.14.0
TSK_SHA256=fb6ea1801bcfc4c7d3a283d7592c6bd65add655411749513b5c429b86541e9a9
curl -fsSL -o "$WORK/tsk.tgz" "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-$TSK_VER/sleuthkit-$TSK_VER.tar.gz"
echo "$TSK_SHA256  $WORK/tsk.tgz" | sha256sum -c -
tar -C "$WORK" -xzf "$WORK/tsk.tgz"
( cd "$WORK/sleuthkit-$TSK_VER" && ./configure --prefix="$ROOT/tsk-$TSK_VER" --disable-java --disable-shared --enable-static \
    --without-libewf --without-libvhdi --without-libvmdk --without-afflib --without-zlib >/dev/null && make -j"$(nproc)" >/dev/null && make install >/dev/null )

YARA_VER=4.5.8
YARA_COMMIT=84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8        # tag v4.5.8 as resolved when the build was validated; verified below
git clone -q https://github.com/VirusTotal/yara "$WORK/yara"
git -C "$WORK/yara" checkout -q "$YARA_COMMIT"
[ "$(git -C "$WORK/yara" rev-parse HEAD)" = "$YARA_COMMIT" ]
( cd "$WORK/yara" && ./bootstrap.sh >/dev/null 2>&1 && ./configure --prefix="$ROOT/yara-$YARA_VER" --disable-shared --without-crypto --disable-magic --disable-cuckoo --disable-dotnet >/dev/null \
    && make -j"$(nproc)" >/dev/null && make install >/dev/null )

"$ROOT/tsk-$TSK_VER/bin/mmls" -V
"$ROOT/yara-$YARA_VER/bin/yara" --version
echo "Add to PATH: $ROOT/tsk-$TSK_VER/bin:$ROOT/yara-$YARA_VER/bin"
