# mmls fixtures

REAL tool output, recorded. Each `<name>.out` / `.exit` / `.stderr` triple is what `mmls -t dos -i raw <image>` printed, returned and wrote to stderr
(the image path in stderr is replaced by `<IMG>`). The images are built by `tests/support_mmls_fixtures.py` (hand-assembled MBR + genuine ext4
partitions made by mke2fs); `images.json` holds their sha256 so drift in the builder, e2fsprogs or the tool is detected by
`tests/integration/test_mmls_real.py`. Tool: The Sleuth Kit 4.14.0. Images that kind detection refuses (`badsig`, `gpt_protective`, `ntfs_boot`,
`ext_with_55aa`) never reach mmls in the product; only their hashes are recorded. To re-record after an intended change, run the snippet in
the Phase 11 section of docs/spec/ANALYSIS.md.
