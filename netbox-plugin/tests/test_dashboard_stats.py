import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace


path = (
    Path(__file__).resolve().parents[1]
    / "netbox_l2_topology"
    / "site_filters.py"
)

spec = importlib.util.spec_from_file_location(
    "dashboard_stats_test_module", path
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

summarize_links = module.summarize_links


def site(pk, slug):
    return SimpleNamespace(pk=pk, slug=slug, name=slug)


def link(a, b=None, status="candidate",
         local_id=None, remote_id=None):
    unresolved = b is None
    return SimpleNamespace(
        status=status,
        local_interface=SimpleNamespace(
            device_id=local_id if local_id is not None else 1000 + a,
            device=SimpleNamespace(site_id=a),
        ),
        remote_interface=(
            None if unresolved else SimpleNamespace(
                device_id=remote_id if remote_id is not None else 1000 + b,
                device=SimpleNamespace(site_id=b),
            )
        ),
        remote_interface_id=None if unresolved else 1,
    )


class DashboardStatsTests(unittest.TestCase):

    def test_empty_dashboard(self):
        result = summarize_links([], [site(11, "site-a")])

        self.assertEqual(result["total_links"], 0)
        self.assertEqual(result["mapped_devices"], 0)
        self.assertEqual(result["mapped_sites"], 0)
        self.assertEqual(result["attention_links"], 0)

    def test_unique_devices(self):
        links = [
            link(11, 11, "verified", 101, 102),
            link(11, 29, "candidate", 101, 201),
            link(29, status="candidate", local_id=201),
        ]

        result = summarize_links(
            links, [site(11, "site-a"), site(29, "site-b")]
        )

        self.assertEqual(result["mapped_devices"], 3)
        self.assertEqual(result["unresolved_links"], 1)

    def test_summary_and_site_counts(self):
        links = [
            link(11, 11, "verified"),
            link(11, 29, "candidate"),
            link(29, 11, "conflict"),
            link(11, status="manual"),
            link(29, 29, "stale"),
        ]

        result = summarize_links(
            links,
            [site(11, "site-a"), site(29, "site-b"), site(2, "site-c")],
        )

        self.assertEqual(result["total_links"], 5)
        self.assertEqual(result["verified_links"], 1)
        self.assertEqual(result["unresolved_links"], 1)
        self.assertEqual(result["attention_links"], 3)
        self.assertEqual(result["mapped_sites"], 2)

        rows = {row["slug"]: row for row in result["site_rows"]}

        self.assertEqual(rows["site-a"]["internal_links"], 1)
        self.assertEqual(rows["site-a"]["unresolved_links"], 1)
        self.assertEqual(rows["site-a"]["external_links"], 2)
        self.assertEqual(rows["site-b"]["internal_links"], 1)
        self.assertEqual(rows["site-b"]["external_links"], 2)
        self.assertEqual(rows["site-c"]["internal_links"], 0)


if __name__ == "__main__":
    unittest.main()
