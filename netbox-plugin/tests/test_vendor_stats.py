import importlib.util
import unittest
from pathlib import Path


path = (
    Path(__file__).resolve().parents[1]
    / "netbox_l2_topology"
    / "vendor_stats.py"
)

spec = importlib.util.spec_from_file_location("vendor_stats_test", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

build_vendor_coverage = module.build_vendor_coverage


def row(vendor, total):
    return {
        "device_type__manufacturer__name": vendor,
        "total": total,
    }


class VendorStatsTests(unittest.TestCase):

    def test_synthetic_inventory_example(self):
        result = build_vendor_coverage(
            [
                row("Aruba", 12),
                row("Cisco", 3),
                row("D-Link", 5),
            ],
            [
                row("Aruba", 9),
                row("Cisco", 2),
            ],
        )

        self.assertEqual(result["inventory_count"], 20)
        self.assertEqual(result["inventory_mapped_count"], 11)
        self.assertEqual(result["inventory_unmapped_count"], 9)
        self.assertEqual(result["inventory_coverage_percent"], 55.0)

        vendors = {r["name"]: r for r in result["vendor_rows"]}

        self.assertEqual(vendors["Aruba"]["coverage_percent"], 75.0)
        self.assertEqual(vendors["Cisco"]["coverage_percent"], 66.7)
        self.assertEqual(vendors["D-Link"]["mapped"], 0)

    def test_empty_inventory(self):
        result = build_vendor_coverage([], [])

        self.assertEqual(result["inventory_count"], 0)
        self.assertEqual(result["inventory_coverage_percent"], 0.0)
        self.assertEqual(result["vendor_rows"], [])

    def test_unknown_manufacturer(self):
        result = build_vendor_coverage(
            [row(None, 2)],
            [row(None, 1)],
        )

        self.assertEqual(result["vendor_rows"][0]["name"], "Unknown")
        self.assertEqual(result["vendor_rows"][0]["coverage_percent"], 50.0)

    def test_invalid_coverage_is_rejected(self):
        with self.assertRaises(ValueError):
            build_vendor_coverage(
                [row("Cisco", 1)],
                [row("Cisco", 2)],
            )


if __name__ == "__main__":
    unittest.main()
