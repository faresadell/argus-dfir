import hashlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "packages", "core"))

from argus_core.hashchain import GENESIS, ChainEntry, make_entry, verify_chain  # noqa: E402
from argus_core.streamhash import StreamHasher, hash_file, hash_stream, verify_file  # noqa: E402


def build_chain(n):
    entries, prev = [], None
    for i in range(n):
        prev = make_entry(prev, {"action": "uploaded", "i": i, "note": "ملاحظة"})
        entries.append(prev)
    return entries


class HashChainTests(unittest.TestCase):
    def test_valid_chain_verifies(self):
        r = verify_chain(build_chain(50))
        self.assertTrue(r.ok)
        self.assertEqual(r.checked, 50)

    def test_first_entry_links_to_genesis(self):
        self.assertEqual(build_chain(1)[0].prev_hash, GENESIS)

    def test_payload_edit_detected(self):
        e = build_chain(5)
        e[2] = ChainEntry(e[2].seq, e[2].prev_hash, {**e[2].payload, "i": 999}, e[2].entry_hash)
        r = verify_chain(e)
        self.assertFalse(r.ok)
        self.assertEqual(r.broken_at_seq, 3)

    def test_deletion_detected(self):
        e = build_chain(5)
        del e[2]
        r = verify_chain(e)
        self.assertFalse(r.ok)
        self.assertEqual(r.broken_at_seq, 4)

    def test_reorder_detected(self):
        e = build_chain(5)
        e[1], e[2] = e[2], e[1]
        self.assertFalse(verify_chain(e).ok)

    def test_recomputed_hash_after_edit_still_breaks_next_link(self):
        e = build_chain(5)
        edited = make_entry(
            ChainEntry(e[1].seq, e[1].prev_hash, e[1].payload, e[1].entry_hash),
            {"action": "forged"},
        )
        e[2] = edited
        r = verify_chain(e)
        self.assertFalse(r.ok)
        self.assertEqual(r.broken_at_seq, 4)

    def test_tail_truncation_is_not_detectable_by_chain_alone(self):
        # Documented limitation: dropping the last entries yields a valid shorter chain.
        # The platform must also store the latest hash/seq externally (anchor) to detect this.
        self.assertTrue(verify_chain(build_chain(5)[:3]).ok)


class StreamHashTests(unittest.TestCase):
    def test_matches_hashlib_on_multi_chunk_data(self):
        data = os.urandom(3 * 1024 * 1024 + 123)
        d = hash_stream(io.BytesIO(data), chunk_size=64 * 1024)
        self.assertEqual(d.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(d.sha1, hashlib.sha1(data).hexdigest())
        self.assertEqual(d.md5, hashlib.md5(data).hexdigest())
        self.assertEqual(d.size, len(data))

    def test_empty_input(self):
        d = hash_stream(io.BytesIO(b""))
        self.assertEqual(d.sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(d.size, 0)

    def test_incremental_equals_whole(self):
        data = os.urandom(10_000)
        h = StreamHasher()
        for i in range(0, len(data), 997):
            h.update(data[i : i + 997])
        self.assertEqual(h.digests().sha256, hashlib.sha256(data).hexdigest())

    def test_verify_file_detects_single_byte_change(self):
        data = bytearray(os.urandom(200_000))
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            path = f.name
        try:
            good = hashlib.sha256(bytes(data)).hexdigest()
            self.assertTrue(verify_file(path, good))
            data[100_000] ^= 0x01
            with open(path, "wb") as f:
                f.write(data)
            self.assertFalse(verify_file(path, good))
            self.assertEqual(hash_file(path).size, 200_000)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
