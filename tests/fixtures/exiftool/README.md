# ExifTool fixtures

**Recorded** tool output (`origin: recorded`, `expected_source: tool_output`). They are NOT independent ground truth: they only show that the
adapter's parser still turns the SAME recorded bytes into the SAME observations (regression). They say nothing about whether ExifTool's
output is forensically correct.

Each `<name>.json` / `.exit` / `.stderr` triple is what `exiftool -j -G1 -a -struct <input>` printed (stdout), returned (exit code) and wrote
(stderr), captured through `ExifToolAdapter.build_argv` + `run_isolated` (network-isolated) with **ExifTool 13.59** (the copy in
`/home/claude/thirdparty/exiftool`, run with the system perl) on Linux x86-64, on 2026-10-25. The temporary working directory is replaced by `<dir>`.
The inputs are not stored: `inputs.json` names the helper in `tests/support_files.py` that builds each one, and the SHA-256 of the file that was
fed to the tool (informational: it depends on the installed Pillow/reportlab, so it is not asserted anywhere).

Values such as `System:FileModifyDate`, `System:FileSize` and `System:Directory` describe the temporary working copy at recording time and are
kept verbatim (they are exactly what the tool printed; the graph normalizer already ignores working-copy file dates).

| name | input | exit |
|---|---|---|
| jpeg_basic | JPEG, Make `ARGUS-TEST-MAKER`, comment, 16x12 | 0 |
| png_basic | PNG 10x7 | 0 |
| pdf_basic | PDF, Title `T-ARGUS`, Author `A-ARGUS` | 0 |
| corrupt_jpeg | JPEG signature followed by junk | 0 (warning in the JSON) |
| junk | plain bytes, named `.jpg` | 1 |
