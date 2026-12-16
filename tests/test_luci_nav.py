"""Offline checks for the two bounded LuCI load fixes.

Stand-ins below are inert text, not vendor JavaScript. Real pinned bytes are
verified separately on safe copies; no firmware asset enters this candidate.
"""

import contextlib
import hashlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "prepare_archer_c20_luci", ROOT / "scripts/prepare-archer-c20-luci.py"
)
prep = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prep)

JS = b"// inert module loader stand-in\n" + prep.LUCI_JS_OLD + b"\n"
HDR = b"head\n" + prep.LUCI_HEADER_OLD + b"\n<script>L=new LuCI({});</script>\n"
TH = b"theme\n" + prep.THEME_HEADER_OLD + b"\n</head>\n"
CBI = b"// inert cbi stand-in\n"

PATCHED = {
    prep.LUCI_HEADER: HDR.replace(prep.LUCI_HEADER_OLD, prep.LUCI_HEADER_NEW, 1),
    prep.THEME_HEADER: TH.replace(prep.THEME_HEADER_OLD, prep.THEME_HEADER_NEW, 1),
    prep.LUCI_JS: JS.replace(prep.LUCI_JS_OLD, prep.LUCI_JS_NEW, 1),
}
BEFORE = {
    prep.LUCI_HEADER: HDR,
    prep.THEME_HEADER: TH,
    prep.LUCI_JS: JS,
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class LuciNavStaging(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.lab = Path(self._tmp.name) / "squashfs-root"
        self.paths = {}
        for relative, data in BEFORE.items():
            path = self.lab / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.paths[relative] = path
        (self.lab / prep.CBI_JS).parent.mkdir(parents=True, exist_ok=True)
        (self.lab / prep.CBI_JS).write_bytes(CBI)

    def pinned(self, **overrides):
        values = {
            "LUCI_HEADER_SHA256": sha(HDR),
            "THEME_HEADER_SHA256": sha(TH),
            "LUCI_JS_SHA256": sha(JS),
            "CBI_JS_SHA256": sha(CBI),
            "LUCI_HEADER_PATCHED_SHA256": sha(PATCHED[prep.LUCI_HEADER]),
            "THEME_HEADER_PATCHED_SHA256": sha(PATCHED[prep.THEME_HEADER]),
            "LUCI_JS_PATCHED_SHA256": sha(PATCHED[prep.LUCI_JS]),
        }
        values.update(overrides)
        return [patch.object(prep, key, value) for key, value in values.items()]

    def run_patch(self, stock=False, **overrides):
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            for item in self.pinned(**overrides):
                stack.enter_context(item)
            with contextlib.redirect_stdout(out):
                prep.patch_luci_nav(self.lab, stock=stock)
        return out.getvalue()

    def test_shipped_digests_are_pinned(self):
        self.assertEqual(prep.LUCI_JS_SHA256, "c2df9f2291cdc6f4c74f8ec819545fbf44957053033f3362e80eff3794a96e1b")
        self.assertEqual(prep.CBI_JS_SHA256, "0102055c56e2e0bf7e190eb1df37f5bc4e3be13afe1fb11e4d1276d3d35859de")
        self.assertEqual(prep.LUCI_HEADER_SHA256, "565b46948eec24b579210bbaa4b63ce517e44ef63c6da757db4db2a6620a32d5")
        self.assertEqual(prep.THEME_HEADER_SHA256, "ff7b617ed5bccdfc19dc415d86d0ef34d67e1b97f8440eac443b58a6a3ac2308")
        self.assertEqual(prep.LUCI_JS_PATCHED_SHA256, "fcec7f261381302bef3fb511319b9da15f02aa35554d9fdd283e4c3253853c00")
        self.assertEqual(prep.LUCI_HEADER_PATCHED_SHA256, "cd64f6aacc989045540c4c4aa8bba3fb835c632d3cb0ccd1a83463aa8868b990")
        self.assertEqual(prep.THEME_HEADER_PATCHED_SHA256, "cbedf156cd448e4f04a3c5b4338829c47335b9814f5036d4491d282fe1c796d3")

    def test_patch_applies_only_to_staged_copies(self):
        out = self.run_patch()
        for relative, expected in PATCHED.items():
            self.assertEqual(self.paths[relative].read_bytes(), expected)
        self.assertEqual((self.lab / prep.CBI_JS).read_bytes(), CBI)
        self.assertNotIn(prep.LUCI_HEADER_OLD, self.paths[prep.LUCI_HEADER].read_bytes())
        self.assertNotIn(prep.THEME_HEADER_OLD, self.paths[prep.THEME_HEADER].read_bytes())
        self.assertIn(b"__luciNavLuciFailed=true", self.paths[prep.LUCI_HEADER].read_bytes())
        self.assertIn(b"__luciNavCbiFailed=true", self.paths[prep.THEME_HEADER].read_bytes())
        self.assertIn(b"XHR request timed out", self.paths[prep.LUCI_JS].read_bytes())
        self.assertIn(b"XHR request aborted by browser", self.paths[prep.LUCI_JS].read_bytes())
        self.assertIn("<\\/script>".encode(), self.paths[prep.LUCI_HEADER].read_bytes())
        self.assertIn("one-time onerror fallback", out)
        self.assertFalse(list(self.lab.rglob("*.tmp")))

    def test_duplicate_patch_site_is_refused_without_partial_write(self):
        duplicate = HDR + HDR
        self.paths[prep.LUCI_HEADER].write_bytes(duplicate)
        with self.assertRaises(SystemExit) as caught:
            self.run_patch(LUCI_HEADER_SHA256=sha(duplicate))
        self.assertIn("expected exactly one patch site", str(caught.exception))
        self.assertEqual(self.paths[prep.LUCI_HEADER].read_bytes(), duplicate)
        for relative, expected in BEFORE.items():
            if relative != prep.LUCI_HEADER:
                self.assertEqual(self.paths[relative].read_bytes(), expected)

    def test_unknown_input_digest_is_refused_without_partial_write(self):
        altered = JS + b"\n"
        self.paths[prep.LUCI_JS].write_bytes(altered)
        with self.assertRaises(SystemExit) as caught:
            self.run_patch()
        self.assertIn("SHA-256 mismatch", str(caught.exception))
        self.assertEqual(self.paths[prep.LUCI_JS].read_bytes(), altered)
        self.assertFalse(list(self.lab.rglob("*.tmp")))

    def test_symlinked_pinned_file_is_refused(self):
        outside = Path(self._tmp.name) / "outside.js"
        outside.write_bytes(JS)
        self.paths[prep.LUCI_JS].unlink()
        self.paths[prep.LUCI_JS].symlink_to(outside)
        with self.assertRaises(SystemExit) as caught:
            self.run_patch()
        self.assertIn("unsafe or missing staged guest file", str(caught.exception))

    def test_stock_path_preserves_every_byte(self):
        out = self.run_patch(stock=True)
        for relative, expected in BEFORE.items():
            self.assertEqual(self.paths[relative].read_bytes(), expected)
        self.assertEqual((self.lab / prep.CBI_JS).read_bytes(), CBI)
        self.assertIn("--stock-luci", out)

    def test_single_retry_only_and_no_generic_network_change(self):
        new = prep.LUCI_JS_NEW
        self.assertEqual(new.count(b"Request.get(url,{cache:true})"), 2)
        self.assertEqual(new.count(b"compileClass"), 1)
        self.assertLess(new.index(b".catch(e=>{"), new.index(b".then(compileClass)"))
        self.assertIn(b".catch(e=>{", new)
        self.assertNotIn(b"XMLHttpRequest", new)
        self.assertNotIn(b"onreadystatechange", new)
        self.assertNotIn(b"Request.post", new)
        self.assertNotIn(b"setTimeout", new)
        self.assertNotIn(b"setInterval", new)


if __name__ == "__main__":
    unittest.main()
