import unittest
from pathlib import Path


class TemplateExtensionTests(unittest.TestCase):

    def test_neighbors_extension_targets_devices_only(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "netbox_l2_topology"
            / "template_content.py"
        )

        source = path.read_text(encoding="utf-8")

        self.assertIn(
            "    models = ['dcim.device']",
            source,
        )
        self.assertNotIn(
            "    model = 'dcim.device'",
            source,
        )


if __name__ == "__main__":
    unittest.main()
