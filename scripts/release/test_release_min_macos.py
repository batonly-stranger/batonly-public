#!/usr/bin/env python3
"""The app bundle declares the oldest macOS it works on, 13.0 or newer.

Run: python3 -I scripts/release/test_release_min_macos.py

Without the key Tauri writes 10.13, and older web views cannot open the app's
dialogs. Every config file a build can merge is read: none may lower it.
Standard library only.
"""

import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
APP = Path(__file__).resolve().parents[2] / "apps" / "desktop" / "src-tauri"
LEAST = (13, 0)


def declared(config):
    return config.get("bundle", {}).get("macOS", {}).get("minimumSystemVersion")


def version(text):
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (2 - len(parts)))


class MinimumMacos(unittest.TestCase):
    def test_the_main_config_declares_it(self):
        value = declared(json.loads((APP / "tauri.conf.json").read_text(encoding="utf-8")))
        self.assertIsInstance(value, str, "bundle.macOS.minimumSystemVersion is missing")
        self.assertGreaterEqual(version(value), LEAST)

    def test_no_merged_config_lowers_it(self):
        found = sorted(APP.glob("tauri*.conf*.json"))
        self.assertGreater(len(found), 1)
        for path in found:
            config = json.loads(path.read_text(encoding="utf-8"))
            macos = config.get("bundle", {}).get("macOS", {})
            if "minimumSystemVersion" in macos:
                # null in a merged file removes the key.
                self.assertIsNotNone(macos["minimumSystemVersion"], path.name)
                self.assertGreaterEqual(version(macos["minimumSystemVersion"]), LEAST, path.name)


if __name__ == "__main__":
    unittest.main()
