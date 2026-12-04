#!/usr/bin/env bash
# Build the pinned forensic tools from source into $PREFIX_ROOT (default /opt/argus-tools). Nothing is installed system-wide.
# Every source is pinned: release tarballs by sha256, git sources by full commit id. A mismatch aborts the build (set -e).
# Select tools with TOOLS (default: "tsk qpdf exiftool yara"), e.g. TOOLS="tsk qpdf exiftool".
# Needs: gcc g++ make curl git, plus autoconf automake libtool pkg-config bison (yara), cmake libjpeg-dev zlib1g-dev (qpdf; their static archives are linked), perl (exiftool, at runtime too).
#
# What this does NOT establish: these binaries are built here, so their hashes differ from the lock machine's (env/rootfs.lock.json).
# They give the pinned VERSIONS from verified SOURCES, which is what the tool-dependent tests need. They do not satisfy the release
# gate, which compares installed binaries with the lock and is not loosened for them (docs/RELEASE_ENVIRONMENT.md).
set -euo pipefail
ROOT="${PREFIX_ROOT:-/opt/argus-tools}"
TOOLS="${TOOLS:-tsk qpdf exiftool yara}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
want() { case " $TOOLS " in *" $1 "*) return 0;; *) return 1;; esac; }
paths=()

TSK_VER=4.14.0
TSK_SHA256=fb6ea1801bcfc4c7d3a283d7592c6bd65add655411749513b5c429b86541e9a9
if want tsk; then
  curl -fsSL -o "$WORK/tsk.tgz" "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-$TSK_VER/sleuthkit-$TSK_VER.tar.gz"
  echo "$TSK_SHA256  $WORK/tsk.tgz" | sha256sum -c -
  tar -C "$WORK" -xzf "$WORK/tsk.tgz"
  # TSK 4.14.0 predates C23 (crc.h declares `typedef unsigned bool`), and gcc >= 15 defaults to C23: pin the dialect it was written for.
  ( cd "$WORK/sleuthkit-$TSK_VER" && CFLAGS="${CFLAGS:--O2} -std=gnu17" ./configure --prefix="$ROOT/tsk-$TSK_VER" --disable-java --disable-shared --enable-static \
      --without-libewf --without-libvhdi --without-libvmdk --without-afflib --without-zlib >/dev/null && make -j"$(nproc)" >/dev/null && make install >/dev/null )
  "$ROOT/tsk-$TSK_VER/bin/mmls" -V
  paths+=("$ROOT/tsk-$TSK_VER/bin")
fi

# qpdf: the release tarball's sha256 equals the one upstream publishes next to it (qpdf-11.9.0.sha256 on the GitHub release),
# checked when the pin was set (2026-12-04). That file is from the same origin; its GPG signature was not verified.
QPDF_VER=11.9.0
QPDF_SHA256=9f5d6335bb7292cc24a7194d281fc77be2bbf86873e8807b85aeccfbff66082f
if want qpdf; then
  curl -fsSL -o "$WORK/qpdf.tgz" "https://github.com/qpdf/qpdf/releases/download/v$QPDF_VER/qpdf-$QPDF_VER.tar.gz"
  echo "$QPDF_SHA256  $WORK/qpdf.tgz" | sha256sum -c -
  tar -C "$WORK" -xzf "$WORK/qpdf.tgz"
  # Native crypto only (no OpenSSL/GnuTLS), static libqpdf, and zlib/libjpeg linked statically from the -dev packages' archives, so the
  # binary needs no libjpeg at runtime. pkg-config is bypassed because it would select the shared libraries.
  ZLIB_A="$(gcc -print-file-name=libz.a)"; JPEG_A="$(gcc -print-file-name=libjpeg.a)"
  [ -f "$ZLIB_A" ] && [ -f "$JPEG_A" ] || { echo "static libz.a/libjpeg.a not found (install zlib1g-dev, libjpeg-dev)" >&2; exit 1; }
  cmake -S "$WORK/qpdf-$QPDF_VER" -B "$WORK/qpdf-build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$ROOT/qpdf-$QPDF_VER" \
      -DPKG_CONFIG_EXECUTABLE=/bin/false -DZLIB_LIB_PATH="$ZLIB_A" -DLIBJPEG_LIB_PATH="$JPEG_A" \
      -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DREQUIRE_CRYPTO_NATIVE=ON -DUSE_IMPLICIT_CRYPTO=OFF -DBUILD_DOC=OFF \
      -DINSTALL_EXAMPLES=OFF -DINSTALL_MANUAL=OFF -DINSTALL_PKGCONFIG=OFF -DINSTALL_CMAKE_PACKAGE=OFF >/dev/null
  cmake --build "$WORK/qpdf-build" -j"$(nproc)" --target qpdf >/dev/null
  install -D -m 0755 "$WORK/qpdf-build/qpdf/qpdf" "$ROOT/qpdf-$QPDF_VER/bin/qpdf"
  if ldd "$ROOT/qpdf-$QPDF_VER/bin/qpdf" | grep -Eq 'libjpeg|libz\.'; then echo "qpdf is dynamically linked to zlib/libjpeg" >&2; exit 1; fi
  "$ROOT/qpdf-$QPDF_VER/bin/qpdf" --version | head -1
  paths+=("$ROOT/qpdf-$QPDF_VER/bin")
fi

# ExifTool: pinned by commit (deploy/tools/manifest.json). The `exiftool` script at that commit must be byte-identical to the one the
# lock machine has (env/rootfs.lock.json tools.exiftool.sha256): checked here, so the pinned commit and the lock cannot drift apart.
EXIF_VER=13.59
EXIF_COMMIT=2200871d9cef988051d2a99d67df3bda6cbb30a8
EXIF_SCRIPT_SHA256=a6b8018093845ac93011307bac4ab630d6604b2365fc7f66bb88c88d7dedb5ed
if want exiftool; then
  git init -q "$WORK/exiftool"
  git -C "$WORK/exiftool" fetch -q --depth 1 https://github.com/exiftool/exiftool "$EXIF_COMMIT"
  git -C "$WORK/exiftool" checkout -q FETCH_HEAD
  [ "$(git -C "$WORK/exiftool" rev-parse HEAD)" = "$EXIF_COMMIT" ]
  echo "$EXIF_SCRIPT_SHA256  $WORK/exiftool/exiftool" | sha256sum -c -
  mkdir -p "$ROOT/exiftool-$EXIF_VER"
  cp -a "$WORK/exiftool/exiftool" "$WORK/exiftool/lib" "$ROOT/exiftool-$EXIF_VER/"
  [ "$("$ROOT/exiftool-$EXIF_VER/exiftool" -ver)" = "$EXIF_VER" ]
  echo "exiftool $EXIF_VER"
  paths+=("$ROOT/exiftool-$EXIF_VER")
fi

YARA_VER=4.5.8
YARA_COMMIT=84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8        # tag v4.5.8 as resolved when the build was validated; verified below
if want yara; then
  git clone -q https://github.com/VirusTotal/yara "$WORK/yara"
  git -C "$WORK/yara" checkout -q "$YARA_COMMIT"
  [ "$(git -C "$WORK/yara" rev-parse HEAD)" = "$YARA_COMMIT" ]
  ( cd "$WORK/yara" && ./bootstrap.sh >/dev/null 2>&1 && ./configure --prefix="$ROOT/yara-$YARA_VER" --disable-shared --without-crypto --disable-magic --disable-cuckoo --disable-dotnet >/dev/null \
      && make -j"$(nproc)" >/dev/null && make install >/dev/null )
  "$ROOT/yara-$YARA_VER/bin/yara" --version
  paths+=("$ROOT/yara-$YARA_VER/bin")
fi

( IFS=:; echo "Add to PATH: ${paths[*]}" )
