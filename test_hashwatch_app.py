import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import hashwatch_app as app


class FolderCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.site, self.data = Path(tmp.name, "site"), Path(tmp.name, "data")
        self.site.mkdir()
        (self.site / "index.html").write_text("hi")


class LogicTests(FolderCase):
    def test_save_check_accept(self):
        self.assertEqual(app.save_baseline(self.data, self.site, [], None), (1, {}))
        self.assertFalse(app.check_folder(self.data, self.site, None).changed)
        (self.site / "shell.php").write_text("x")
        result = app.check_folder(self.data, self.site, None)
        self.assertEqual(app.rows(result), [("Added", "shell.php", "New file")])
        app.accept_result(self.data, result)
        self.assertFalse(app.check_folder(self.data, self.site, None).changed)

    def test_accept_trusts_only_what_was_shown(self):
        app.save_baseline(self.data, self.site, [], b"k")
        (self.site / "expected.txt").write_text("x")
        result = app.check_folder(self.data, self.site, b"k")
        (self.site / "sneaky.php").write_text("x")          # arrives after the review
        (self.site / "expected.txt").write_text("swapped")  # so does this edit
        app.accept_result(self.data, result)
        after = app.check_folder(self.data, self.site, b"k").diff
        self.assertEqual(after["added"], ["sneaky.php"])
        self.assertEqual([m["path"] for m in after["modified"]], ["expected.txt"])

    def test_signature_problems_are_reported_in_app_words(self):
        app.save_baseline(self.data, self.site, [], b"k")
        for key, text in ((None, "enter the signing key"), (b"wrong", "does not match")):
            with self.assertRaises(ValueError) as e:
                app.check_folder(self.data, self.site, key)
            self.assertIn(text, app.friendly(e.exception))
        path = app.baseline_path(self.data, self.site)
        data = json.loads(path.read_text())
        data["hmac"] = None
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError) as e:
            app.check_folder(self.data, self.site, b"k")
        self.assertIn("not signed", app.friendly(e.exception))
        self.assertNotIn("HASHWATCH_KEY", app.friendly(e.exception))
        self.assertNotIn("init", app.friendly(e.exception))

    def test_key_is_never_written(self):
        app.save_baseline(self.data, self.site, [], b"very-secret-key")
        for f in self.data.iterdir():
            self.assertNotIn("very-secret-key", f.read_text())

    def test_same_named_folders_get_separate_baselines(self):
        other = self.site / "site"
        other.mkdir()
        self.assertNotEqual(app.baseline_path(self.data, self.site),
                            app.baseline_path(self.data, other))


class WindowTests(FolderCase):
    """Drives the real window; skipped when there is no display."""

    def setUp(self):
        super().setUp()
        import tkinter
        try:
            self.root = app.make_root()
        except tkinter.TclError as e:
            self.skipTest(f"no display: {e}")
        self.app = app.App(self.root, self.data)
        self.addCleanup(self.app.close)

    def wait(self, until=None):
        end = time.time() + 10
        while (self.app.busy or (until and not until())) and time.time() < end:
            self.root.update()
            time.sleep(0.01)
        self.assertTrue(not self.app.busy and (not until or until()))

    def on(self, button):
        return not button.instate(["disabled"])

    def test_full_workflow(self):
        a = self.app
        self.assertFalse(self.on(a.save_btn))
        a.folder.set(str(self.site))
        self.assertTrue(self.on(a.save_btn))
        self.assertFalse(self.on(a.check_btn))
        a.key.set("k")
        a.save_btn.invoke()
        self.wait()
        self.assertIn("signed", a.banner.cget("text"))

        (self.site / "shell.php").write_text("x")
        a.check_btn.invoke()
        self.wait()
        self.assertEqual(len(a.tree.get_children()), 1)
        self.assertIn("signature verified", a.status.cget("text"))
        with mock.patch.object(a.messagebox, "askyesno", return_value=False):
            a.accept_btn.invoke()
        self.assertTrue(a.result.changed)  # said no: nothing accepted
        with mock.patch.object(a.messagebox, "askyesno", return_value=True):
            a.accept_btn.invoke()
        self.wait()
        a.check_btn.invoke()
        self.wait()
        self.assertIn("No changes", a.banner.cget("text"))

        a.key.set("wrong")
        a.check_btn.invoke()
        self.wait()
        self.assertIn("does not match", a.banner.cget("text"))
        self.assertFalse(self.on(a.accept_btn))

    def test_watch_alerts_once_and_stops_on_tampering(self):
        a = self.app
        app.save_baseline(self.data, self.site, [], None)
        a.folder.set(str(self.site))
        a.interval.set("1")
        with mock.patch.object(a.root, "bell") as bell:
            a.watch_btn.invoke()
            self.assertEqual(a.interval.get(), str(app.MIN_INTERVAL))
            a.wait_ms = 30
            self.wait(lambda: a.result is not None)
            self.assertFalse(self.on(a.folder_entry))
            bell.assert_not_called()
            (self.site / "shell.php").write_text("x")
            self.wait(lambda: a.result is not None and a.result.changed)
            first = a.result
            self.wait(lambda: a.result is not None and a.result is not first)
            bell.assert_called_once()
            app.baseline_path(self.data, self.site).write_text("{}")
            self.wait(lambda: not a.watching)
        self.assertIn("Watching stopped", a.banner.cget("text"))


if __name__ == "__main__":
    unittest.main()
