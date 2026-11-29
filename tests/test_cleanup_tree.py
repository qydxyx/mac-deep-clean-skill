#!/usr/bin/env python3
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path


def load_scanner():
    root = Path(__file__).resolve().parents[1]
    path = root / 'scripts' / 'scan-app-leftovers.py'
    spec = importlib.util.spec_from_file_location('leftovers', path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['leftovers'] = mod
    spec.loader.exec_module(mod)
    return mod


class CleanupTreeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_scanner()

    def test_render_dir_tree_lists_nested_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'Toolchain', 'bin'))
            open(os.path.join(tmp, 'Toolchain', 'bin', 'tool'), 'w').close()
            open(os.path.join(tmp, 'readme.txt'), 'w').close()
            os.makedirs(os.path.join(tmp, 'Cache'))
            lines = self.mod.render_dir_tree(tmp, max_depth=2, max_children=24)
            joined = '\n'.join(lines)
            self.assertIn('Toolchain/', joined)
            self.assertIn('readme.txt', joined)
            self.assertIn('Cache/', joined)
            self.assertTrue(any(line.startswith('├── ') or line.startswith('└── ') for line in lines))

    def test_render_dir_tree_truncates(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(8):
                open(os.path.join(tmp, f'file-{i}.dat'), 'w').close()
            lines = self.mod.render_dir_tree(tmp, max_depth=2, max_children=3)
            joined = '\n'.join(lines)
            self.assertIn('… 5 more', joined)

    def test_planned_clean_skips_orange_by_default(self):
        Finding = self.mod.Finding
        green = Finding('g', '/tmp/g', 10, 'Cache', False, self.mod.RISK_GREEN, 'x')
        orange = Finding('o', '/tmp/o', 10, 'User AppSupport', False, self.mod.RISK_ORANGE, 'x')
        planned, skipped = self.mod.planned_clean_items(
            [green, orange],
            clean_user=True,
            clean_system=False,
            include_user_data=False,
            only_zero_risk=False,
        )
        self.assertEqual([green], planned)
        self.assertEqual([orange], skipped)


if __name__ == '__main__':
    unittest.main()
