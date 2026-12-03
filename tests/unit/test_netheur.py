"""Network heuristics on SYNTHETIC flow/DNS lists (FIXTURE): thresholds, boundaries and benign controls."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.engine.parsers import netheur as N  # noqa: E402


def flows(times, dport=443, src="10.0.0.5", dst="198.51.100.9", proto="tcp"):
    return [{"proto": proto, "src": src, "dst": dst, "dport": dport, "sport": 40000 + i, "first_ts": t} for i, t in enumerate(times)]


class Beacons(unittest.TestCase):
    def test_regular_interval_is_flagged(self):
        b = N.beacons(flows([1000 + 60 * i for i in range(8)]))
        self.assertEqual([(x["connections"], x["period_s"], x["cv"]) for x in b], [(8, 60.0, 0.0)])

    def test_small_jitter_flagged_large_jitter_not(self):
        rnd = random.Random(1)
        self.assertEqual(len(N.beacons(flows([1000 + 60 * i + rnd.uniform(-2, 2) for i in range(10)]))), 1)
        self.assertEqual(N.beacons(flows([1000 + 60 * i + rnd.uniform(-40, 40) for i in range(10)])), [])

    def test_too_few_too_fast_udp_and_split_destinations_are_not_flagged(self):
        self.assertEqual(N.beacons(flows([1000 + 60 * i for i in range(5)])), [])
        self.assertEqual(N.beacons(flows([1000 + 0.5 * i for i in range(20)])), [])
        self.assertEqual(N.beacons(flows([1000 + 60 * i for i in range(8)], proto="udp")), [])
        mixed = flows([1000 + 60 * i for i in range(8)])
        for i, f in enumerate(mixed):
            f["dport"] = 443 + i % 2
        self.assertEqual(N.beacons(mixed), [])

    def test_bad_timestamps_are_ignored(self):
        self.assertEqual(N.beacons([{"proto": "tcp", "src": "a", "dst": "b", "dport": 1, "first_ts": None}] * 10), [])


class Dns(unittest.TestCase):
    def test_many_long_subdomains(self):
        q = [f"{'a1b2c3d4e5f6g7h8i9j0'}{i:02d}.t.evil.example" for i in range(12)]
        r = N.dns_carriers(q)
        self.assertEqual((r[0]["parent"], r[0]["distinct_queries"]), ("evil.example", 12))

    def test_ordinary_names_are_not_flagged(self):
        self.assertEqual(N.dns_carriers(["www.example.com", "mail.example.com", "a.b.c.example.org"] * 5), [])

    def test_single_very_long_name(self):
        self.assertEqual(N.dns_carriers(["x" * 55 + ".example.com"])[0]["kind"], "very_long_name")

    def test_nine_long_names_is_below_threshold(self):
        self.assertEqual(N.dns_carriers([f"{'z' * 21}{i}.t.example.net" for i in range(9)]), [])


if __name__ == "__main__":
    unittest.main()
