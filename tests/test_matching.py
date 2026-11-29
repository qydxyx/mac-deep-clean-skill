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
    spec = importlib.util.spec_from_file_location('leftovers_match', path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['leftovers_match'] = mod
    spec.loader.exec_module(mod)
    return mod


class MatchingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_scanner()
        cls.inv = cls.mod.Inventory(
            names={
                'pixelmator pro', 'clashmac', 'ardia', 'warp', 'helium',
                'gemini', 'mole', 'tailscale',
            },
            bundle_ids={
                'com.pixelmatorteam.pixelmator.x',
                'app.clashmac',
                'com.ardia.browser',
                'dev.warp.warp-stable',
                'net.imput.helium',
                'com.google.geminimacos',
                'io.tailscale.ipn.macsys.network-extension',
            },
        )

    def test_pixelmator_group_container_kept(self):
        self.assertTrue(self.inv.owns('4R6749AYRE.com.pixelmator'))

    def test_old_clash_not_matched_to_clashmac(self):
        self.assertFalse(self.inv.owns('com.follow.clash'))

    def test_short_app_name_ardia(self):
        self.assertTrue(self.inv.owns('Ardia'))
        self.assertTrue(self.inv.owns('com.ardia.browser'))

    def test_warp_team_id_prefix(self):
        self.assertTrue(self.inv.owns('2BBY89MBSN.dev.warp'))

    def test_helium_exact_bid(self):
        self.assertTrue(self.inv.owns('net.imput.helium'))

    def test_uninstalled_affine_not_owned(self):
        self.assertFalse(self.inv.owns('AFFiNE'))
        self.assertFalse(self.inv.owns('CindyGlobal'))
        self.assertFalse(self.inv.owns('com.deepreads.reader'))

    def test_tailscale_sysext_related_cache(self):
        self.assertTrue(self.inv.owns('io.tailscale.ipn.macsys'))

    def test_mole_cli_name(self):
        self.assertTrue(self.inv.owns('mole'))

    def test_cctclearcutlogger_ignored(self):
        self.assertTrue(self.mod.should_ignore_name('CCTClearcutLogger'))


class ClassifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_scanner()

    def test_workspaces_are_orange(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'workspaces'))
            risk, _reason = self.mod.classify_risk(tmp, 'User AppSupport')
            self.assertEqual(risk, self.mod.RISK_ORANGE)

    def test_agent_runtime_is_orange(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'codex-package'))
            os.makedirs(os.path.join(tmp, 'claude-code'))
            risk, _reason = self.mod.classify_risk(tmp, 'User AppSupport')
            self.assertEqual(risk, self.mod.RISK_ORANGE)

    def test_updater_cache_is_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            risk, _reason = self.mod.classify_risk(tmp, 'Updater Cache')
            self.assertEqual(risk, self.mod.RISK_GREEN)

    def test_plain_appsupport_is_yellow(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'Preferences'))
            risk, _reason = self.mod.classify_risk(tmp, 'User AppSupport')
            self.assertEqual(risk, self.mod.RISK_YELLOW)

    def test_code_sign_clone_is_green(self):
        risk, _reason = self.mod.classify_risk(
            '/tmp/net.imput.helium.code_sign_clone', 'VarFolders Staging'
        )
        self.assertEqual(risk, self.mod.RISK_GREEN)


if __name__ == '__main__':
    unittest.main()
