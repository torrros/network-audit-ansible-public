import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace


module_path = (
    Path(__file__).resolve().parents[1]
    / "netbox_l2_topology"
    / "site_filters.py"
)

spec = importlib.util.spec_from_file_location(
    "site_filters_under_test",
    module_path,
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

filter_site_links = module.filter_site_links


def make_link(local_site, remote_site=None, unresolved=False):
    local = SimpleNamespace(
        device=SimpleNamespace(site_id=local_site)
    )

    remote = None if unresolved else SimpleNamespace(
        device=SimpleNamespace(site_id=remote_site)
    )

    return SimpleNamespace(
        local_interface=local,
        remote_interface=remote,
        remote_interface_id=1 if remote else None,
    )


class SiteFilterTests(unittest.TestCase):

    def setUp(self):
        self.internal_site_a = make_link(11, 11)
        self.internal_site_b = make_link(29, 29)
        self.cross_site = make_link(11, 29)
        self.reverse_cross = make_link(29, 11)
        self.unresolved_site_a = make_link(11, unresolved=True)

        self.links = [
            self.internal_site_a,
            self.internal_site_b,
            self.cross_site,
            self.reverse_cross,
            self.unresolved_site_a,
        ]

    def test_full_map(self):
        result = filter_site_links(self.links, None)
        self.assertEqual(len(result), 5)

    def test_site_site_a_internal(self):
        result = filter_site_links(self.links, 11)
        self.assertEqual(
            result,
            [self.internal_site_a, self.unresolved_site_a],
        )

    def test_site_site_b_internal(self):
        result = filter_site_links(self.links, 29)
        self.assertEqual(result, [self.internal_site_b])

    def test_external_links_both_directions(self):
        result = filter_site_links(
            self.links, 11, include_external=True
        )
        self.assertEqual(
            result,
            [
                self.internal_site_a,
                self.cross_site,
                self.reverse_cross,
                self.unresolved_site_a,
            ],
        )

    def test_empty_site(self):
        result = filter_site_links(self.links, 999)
        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
