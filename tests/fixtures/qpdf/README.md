# qpdf fixtures

REAL tool output, recorded. Each `<name>.json` / `.exit` / `.stderr` triple is what `qpdf --json --json-key=qpdf <file>` printed (stdout), returned
(exit code) and wrote (stderr, with the temporary directory replaced by `<dir>`), captured on **qpdf 11.9.0** (Ubuntu package 11.9.0-1build1,
Linux x86-64). The inputs are not stored: `tests/support_files.py::make_info_pdf` rebuilds them byte for byte (the Info dictionary in the table below);
`encrypted` = `qpdf --encrypt userpw-not-secret ownerpw-not-secret 256 --` applied to a `make_info_pdf` file (the passwords are test constants);
`damaged` = the `tz` file with its last 40 bytes removed; `recovered` = the `tz` file with the `startxref` offset replaced by `7`.

| name | Info dictionary / what is special | exit |
|---|---|---|
| tz | Title, Author, Creator, Producer, CreationDate `D:20240501100000+02'00'`, ModDate `D:20240501120000Z` | 0 |
| notz | CreationDate `D:20240501100000` (no zone stated) | 0 |
| incomplete | CreationDate `D:202405` (spec-legal truncated date) | 0 |
| garbage | CreationDate `D:garbage` | 0 |
| none | Title `x` only (no dates) | 0 |
| recovered | `tz` with a wrong startxref: qpdf rebuilds the xref table, warns on stderr, still prints JSON | 3 |
| encrypted | needs a password: error, no JSON | 2 |
| damaged | unrecoverable: error, no JSON | 2 |

`tests/integration/test_qpdf_real.py` regenerates these with the installed qpdf and fails if the recorded files no longer match (drift in the
tool's output format would otherwise go unnoticed). Fixtures that are NOT real tool output are written inline in the unit tests and labelled SYNTHETIC.
