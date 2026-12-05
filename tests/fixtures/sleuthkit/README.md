# Sleuth Kit fixtures

REAL tool output, recorded. Each `<name>.body` / `.exit` / `.stderr` triple is what `fls -f ext -r -p -m / <image>` printed (stdout), returned (exit
code) and wrote (stderr, temporary directory replaced by `<dir>`), captured with **The Sleuth Kit 4.14.0** (built from the official release
tarball, see docs/LICENSE_MATRIX.md) on Linux x86-64. The images are NOT stored: `tests/support_files.py::make_ext_image` rebuilds them byte for byte with the
system `mke2fs` / `debugfs` (recorded with mke2fs 1.47.0 (5-Feb-2023), also reproduced byte for byte by 1.47.2 because `metadata_csum_seed`, a 1.47.2 default, is turned off explicitly; fixed UUID, hash seed and `E2FSPROGS_FAKE_TIME`; ctime pinned with debugfs because `mke2fs -d` stamps
the real clock). `images.json` holds the SHA-256 of every image; the integration test checks it, so a different e2fsprogs build that lays the
image out differently is reported as such instead of silently producing a different fixture.

| name | image | exit |
|---|---|---|
| basic | 2 MiB ext4: docs/a.txt, big.bin (deleted with debugfs), odd\|name dir/b.txt (a real `\|` in a name), symlink `link` | 0 |
| weird | names with a newline, a tab, UTF-8, invalid UTF-8 bytes, `fake (deleted)` (ALLOCATED), `x -> y` (regular file), a symlink named `sl` whose target contains ` -> ` | 0 |
| junk | 4096 reproducible pseudo-random bytes (not a filesystem) | 1 |
| truncated | first 100000 bytes of `basic`: fls lists part of the tree and still exits 0 | 0 |

`tests/integration/test_sleuthkit_real.py` regenerates these with the installed fls and fails if the recorded files no longer match.
Fixtures that are NOT real tool output are written inline in the unit tests and labelled SYNTHETIC.
