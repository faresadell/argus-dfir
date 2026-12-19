"""The committed live Paddle catalog files must stay valid and consistent with each other (public ids only, no secrets)."""
import json
import re
import sys
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "billing"), str(ROOT / "services" / "portal")]
from argus_billing.billing import load_price_map  # noqa: E402
from argus_portal import checkout  # noqa: E402

D = ROOT / "deploy" / "paddle"


class PaddleCatalog(unittest.TestCase):
    def setUp(self):
        self.pm = json.loads((D / "price-map.live.json").read_text())
        self.co = json.loads((D / "checkout.live.json").read_text())

    def test_price_map_loads_and_has_six_prices(self):
        self.assertEqual(len(load_price_map(self.pm)), 6)

    def test_checkout_ids_match_the_price_map(self):
        ids = {v for by in self.co["prices"].values() for v in by.values()}
        self.assertEqual(ids, set(self.pm))
        for plan, by in self.co["prices"].items():
            for cycle, pid in by.items():
                self.assertEqual(self.pm[pid]["plan"], plan)

    def test_checkout_file_parses_with_the_public_live_token(self):
        c = checkout.parse(self.co)
        self.assertEqual(c.environment, "production")
        self.assertTrue(c.client_token.startswith("live_"))
        self.assertEqual(c.discount_id("annual", date(2027, 1, 31)), self.co["discounts"]["annual"])
        self.assertIsNone(c.discount_id("annual", date(2027, 2, 2)))

    def test_a_sandbox_token_is_refused_with_the_production_environment(self):
        with self.assertRaises(checkout.CheckoutConfigError):
            checkout.parse({**self.co, "client_token": "test_" + "a" * 27})

    def test_no_secret_shaped_values(self):
        text = (D / "price-map.live.json").read_text() + (D / "checkout.live.json").read_text()
        self.assertIsNone(re.search(r"pdl_|ntfset_", text))


if __name__ == "__main__":
    unittest.main()
