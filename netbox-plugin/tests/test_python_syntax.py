"""Compile plugin source without importing Django, including REST API modules."""
from pathlib import Path
import unittest


class PluginPythonSyntaxTests(unittest.TestCase):
    def test_all_plugin_python_files_compile(self):
        root = Path(__file__).resolve().parents[1] / 'netbox_l2_topology'
        files = sorted(root.rglob('*.py'))
        self.assertIn(root / 'api/views.py', files)
        self.assertIn(root / 'api/serializers.py', files)
        for path in files:
            with self.subTest(file=str(path.relative_to(root))):
                compile(path.read_bytes(), str(path), 'exec')
