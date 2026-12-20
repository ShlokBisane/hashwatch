import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import hashwatch


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = hashwatch.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class HashwatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "site"
        self.root.mkdir()
        (self.root / "index.html").write_text("<h1>hi</h1>")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "app.js").write_text("console.log(1)")
        (self.root / "debug.log").write_text("noise")
        self.base = str(Path(self.tmp.name) / "base.json")
        os.environ.pop("HASHWATCH_KEY", None)

    def tearDown(self):
        os.environ.pop("HASHWATCH_KEY", None)
        self.tmp.cleanup()

    def test_clean_check_returns_zero(self):
        self.assertEqual(run("init", str(self.root), "-b", self.base)[0], 0)
        code, out, _ = run("check", str(self.root), "-b", self.base)
        self.assertEqual(code, 0)
        self.assertIn("No changes", out)

    def test_detects_added_modified_deleted(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "index.html").write_text("<h1>defaced</h1>")
        (self.root / "sub" / "app.js").unlink()
        (self.root / "shell.php").write_text("<?php ?>")
        code, out, _ = run("check", str(self.root), "-b", self.base, "--json")
        self.assertEqual(code, 1)
        diff = json.loads(out)["changes"]
        self.assertEqual(diff["added"], ["shell.php"])
        self.assertEqual(diff["deleted"], ["sub/app.js"])
        self.assertEqual([m["path"] for m in diff["modified"]], ["index.html"])

    def test_excludes_are_skipped(self):
        run("init", str(self.root), "-b", self.base, "-x", "*.log")
        (self.root / "debug.log").write_text("more noise")
        self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 0)

    def test_hmac_detects_tampered_baseline(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        run("init", str(self.root), "-b", self.base)
        self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 0)

        # An attacker changes a file, then edits the baseline to hide it.
        (self.root / "index.html").write_text("<h1>defaced</h1>")
        data = json.loads(Path(self.base).read_text())
        data["files"]["index.html"]["sha256"] = hashwatch.sha256_file(self.root / "index.html")
        Path(self.base).write_text(json.dumps(data))

        code, _, err = run("check", str(self.root), "-b", self.base)
        self.assertEqual(code, 2)
        self.assertIn("HMAC does not match", err)

    def test_signed_baseline_needs_key(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        run("init", str(self.root), "-b", self.base)
        del os.environ["HASHWATCH_KEY"]
        code, _, err = run("check", str(self.root), "-b", self.base)
        self.assertEqual(code, 2)
        self.assertIn("set HASHWATCH_KEY", err)

    def test_missing_baseline_is_an_error(self):
        code, _, err = run("check", str(self.root), "-b", self.base)
        self.assertEqual(code, 2)
        self.assertIn("run `init` first", err)


if __name__ == "__main__":
    unittest.main()
