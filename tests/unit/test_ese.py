"""ESE reader on SYNTHETIC databases laid out from libyal libesedb (tests/fixtures/esefix.py): FIXTURE tests, not data from a Windows
system. The reader is checked against a real SRUDB.dat in tests/unit/test_srum.py (Reference) when ARGUS_SRUM_SAMPLE is set."""
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import esefix as E  # noqa: E402
from argus_core.engine.parsers import ese  # noqa: E402

COLS = [(1, "Id", 4, 0), (2, "Flag", 1, 0), (3, "Count", 17, 0), (4, "When", 8, 0), (5, "Big", 15, 0), (6, "Ratio", 7, 0), (7, "Guid", 16, 0),
        (128, "Short", 10, 1200), (129, "Blob", 9, 0), (256, "Long", 12, 1200), (257, "Data", 11, 0)]


def db(rows, **kw):
    b = E.Builder()
    b.table("Things", COLS, rows, **kw)
    return ese.Database(b.build())


class Decompression(unittest.TestCase):
    def test_lzxpress_literals_and_match(self):
        self.assertEqual(ese.lzxpress(struct.pack("<I", 1 << 28) + b"abc" + struct.pack("<H", (2 << 3) | 3), 9), b"abcabcabc")

    def test_lzxpress_extended_length(self):
        self.assertEqual(ese.lzxpress(struct.pack("<I", 1 << 30) + b"a" + struct.pack("<H", 7) + b"\x00", 11), b"a" * 11)

    def test_lzxpress_match_before_start(self):
        with self.assertRaises(ValueError):
            ese.lzxpress(struct.pack("<I", 1 << 31) + struct.pack("<H", (4 << 3) | 0), 3)

    def test_seven_bit(self):
        data, kind = ese.decompress(E.seven_bit("SRUM data usage"))
        self.assertEqual((data.rstrip(b"\0"), kind), (b"SRUM data usage", "7bit"))         # 15 x 7 bits pad to 14 bytes: one NUL from padding
        self.assertEqual(ese.decompress(b""), (b"", "empty"))

    def test_lzxpress_header(self):
        body = struct.pack("<I", 0) + b"xyz"
        self.assertEqual(ese.decompress(b"\x18" + struct.pack("<H", 3) + body), (b"xyz", "lzxpress"))


class Header(unittest.TestCase):
    def test_detect(self):
        d = E.Builder().build()
        self.assertTrue(ese.detect(d[:4096]))
        self.assertFalse(ese.detect(b"\0" * 4096))
        self.assertFalse(ese.detect(E.Builder().build(version=0x623)[:4096]))
        self.assertFalse(ese.detect(E.Builder().build(page_size=2048)[:4096]))

    def test_refusals(self):
        with self.assertRaisesRegex(ValueError, "not an ESE"):
            ese.Database(b"\0" * 8192)
        with self.assertRaisesRegex(ValueError, "version"):
            ese.Database(E.Builder().build(version=0x623))
        with self.assertRaisesRegex(ValueError, "page size"):
            ese.Database(E.Builder().build(page_size=2048))

    def test_state(self):
        self.assertEqual(ese.Database(E.Builder().build(state=2)).state_name, "dirty_shutdown")
        self.assertEqual(ese.Database(E.Builder().build()).state_name, "clean_shutdown")


class Records(unittest.TestCase):
    def test_all_column_kinds(self):
        row = {1: 7, 2: True, 3: 65535, 4: E.ole(2024, 6, 1, 3, 4), 5: -(1 << 40), 6: 2.5, 7: "01234567-89ab-cdef-0123-456789abcdef", 128: "hello",
               129: b"\x01\x02", 256: "long text", 257: b"\xff" * 5}
        r = next(db([row]).rows("Things"))
        self.assertEqual(r, {"Id": 7, "Flag": True, "Count": 65535, "When": "2024-06-01T03:04:00.000Z", "Big": -(1 << 40), "Ratio": 2.5,
                             "Guid": "01234567-89ab-cdef-0123-456789abcdef", "Short": "hello", "Blob": b"\x01\x02", "Long": "long text", "Data": b"\xff" * 5})

    def test_nulls_and_missing_columns(self):
        r = next(db([{1: 1, 3: None, 4: E.ole(2020, 1, 1), 129: b"x"}]).rows("Things"))
        self.assertEqual(r["Count"], None)
        self.assertEqual(r["Blob"], b"x")
        self.assertNotIn("Short", r)                                   # empty variable column: absent
        self.assertNotIn("Long", r)                                    # tagged column not stored: absent
        self.assertNotIn("Big", r)                                     # beyond the record's last fixed column

    def test_compressed_tagged_value(self):
        b = E.Builder()
        b.table("T", [(1, "Id", 4, 0), (256, "Name", 12, 1252), (257, "Data", 11, 0)], [{1: 1, 256: ("raw", 0x02, E.seven_bit("compressed name")),
                                                                                       257: ("raw", 0x02, E.seven_bit("abcdefg"))}])
        r = next(ese.Database(b.build()).rows("T"))
        self.assertEqual((r["Name"], r["Data"]), ("compressed name", b"abcdefg\0"))     # binary keeps the padding value (7 x 7 bits pad to 56)

    def test_long_value(self):
        big = bytes(range(256)) * 10                                  # 2,560 bytes in three segments
        r = next(db([{1: 1, 257: ("raw", 0x04, struct.pack("<I", 9))}], long_values={9: big}).rows("Things"))
        self.assertEqual(r["Data"], big)

    def test_missing_long_value_is_an_error_not_a_guess(self):
        r = next(db([{1: 1, 257: ("raw", 0x04, struct.pack("<I", 8))}], long_values={9: b"x"}).rows("Things"))
        self.assertIsNone(r["Data"])
        self.assertIn("long value not found", r["_errors"][0])

    def test_branch_pages_and_defunct_entries(self):
        d = db([{1: i} for i in range(25)], per_leaf=4, defunct_rows=(3, 17))
        ids = [r["Id"] for r in d.rows("Things")]
        self.assertEqual(ids, [i for i in range(25) if i not in (3, 17)])
        self.assertEqual(len(list(d.rows("Things", limit=5))), 5)

    def test_unknown_table(self):
        with self.assertRaises(ValueError):
            next(db([]).rows("Nope"))


class Bounds(unittest.TestCase):
    def test_page_outside_file(self):
        d = db([{1: 1}])
        with self.assertRaisesRegex(ValueError, "outside the file"):
            d.page(10_000)

    def test_tag_outside_page(self):
        b = E.Builder()
        b.table("Things", COLS, [{1: 1}])
        raw = bytearray(b.build())
        root = b.catalog and ese.Database(bytes(raw)).tables["Things"]["root"]
        at = (root + 2) * E.PAGE - 8                                   # tag 1 of the table root
        struct.pack_into("<H", raw, at, 0x1FFF)
        with self.assertRaisesRegex(ValueError, "outside the page"):
            list(ese.Database(bytes(raw)).rows("Things"))

    def test_record_too_short(self):
        with self.assertRaises(ValueError):
            db([]).record(b"\x01", [])


if __name__ == "__main__":
    unittest.main()
