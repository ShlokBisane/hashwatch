import contextlib
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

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


    def test_accept_updates_baseline(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "new.txt").write_text("approved change")
        self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 1)
        code, out, _ = run("accept", str(self.root), "-b", self.base)
        self.assertEqual(code, 0)
        self.assertIn("new.txt", out)
        self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 0)

    def test_accept_with_no_changes(self):
        run("init", str(self.root), "-b", self.base)
        code, out, _ = run("accept", str(self.root), "-b", self.base)
        self.assertEqual(code, 0)
        self.assertIn("Nothing to accept", out)

    def test_accept_keeps_baseline_signed_and_excludes(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        run("init", str(self.root), "-b", self.base, "-x", "*.log")
        (self.root / "new.txt").write_text("x")
        run("accept", str(self.root), "-b", self.base)
        data = json.loads(Path(self.base).read_text())
        self.assertTrue(data["hmac"])
        self.assertIn("*.log", data["excludes"])
        self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 0)

    def test_accept_refuses_unverifiable_baseline(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        run("init", str(self.root), "-b", self.base)
        del os.environ["HASHWATCH_KEY"]
        self.assertEqual(run("accept", str(self.root), "-b", self.base)[0], 2)

    def test_check_writes_jsonl_log_only_on_changes(self):
        log = str(Path(self.tmp.name) / "events.jsonl")
        run("init", str(self.root), "-b", self.base)
        run("check", str(self.root), "-b", self.base, "--log", log)
        self.assertFalse(Path(log).exists())
        (self.root / "evil.sh").write_text("#!/bin/sh")
        run("check", str(self.root), "-b", self.base, "--log", log)
        lines = Path(log).read_text().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["changes"]["added"], ["evil.sh"])

    def test_watch_alerts_once_and_posts_webhook(self):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                received.append(json.loads(self.rfile.read(n)))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            run("init", str(self.root), "-b", self.base)
            (self.root / "shell.php").write_text("<?php ?>")
            log = str(Path(self.tmp.name) / "events.jsonl")
            url = f"http://127.0.0.1:{srv.server_port}/hook"
            code, out, _ = run("watch", str(self.root), "-b", self.base, "-i", "0.05",
                               "--count", "3", "--webhook", url, "--log", log)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(code, 0)
        self.assertEqual(out.count("CHANGES DETECTED"), 1)  # not repeated each loop
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["changes"]["added"], ["shell.php"])
        self.assertEqual(len(Path(log).read_text().splitlines()), 1)

    def test_summarize_lists_changes_and_caps_long_lists(self):
        diff = {"added": [f"f{i}" for i in range(12)], "deleted": ["gone"],
                "modified": [{"path": "index.html", "old_size": 1, "new_size": 2}],
                "permissions": []}
        s = hashwatch.summarize(Path("/site"), diff)
        self.assertIn("14 change(s)", s)
        self.assertIn("(+2 more)", s)
        self.assertIn("modified: index.html", s)
        self.assertIn("deleted: gone", s)

    def test_syslog_on_windows_uses_eventcreate_without_shell(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "shell.php").write_text("x")
        ok = subprocess.CompletedProcess([], 0, "SUCCESS", "")
        with mock.patch.object(hashwatch.sys, "platform", "win32"), \
                mock.patch.object(hashwatch.subprocess, "run", return_value=ok) as m:
            code, _, err = run("check", str(self.root), "-b", self.base, "--syslog")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        cmd = m.call_args.args[0]
        self.assertIsInstance(cmd, list)
        self.assertEqual(cmd[0], "eventcreate")
        self.assertIn("shell.php", cmd[cmd.index("/D") + 1])
        self.assertFalse(m.call_args.kwargs.get("shell"))

    def test_syslog_failure_is_a_warning_not_a_crash(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "shell.php").write_text("x")
        denied = subprocess.CompletedProcess([], 1, "", "ERROR: Access is denied.")
        with mock.patch.object(hashwatch.sys, "platform", "win32"), \
                mock.patch.object(hashwatch.subprocess, "run", return_value=denied):
            code, _, err = run("check", str(self.root), "-b", self.base, "--syslog")
        self.assertEqual(code, 1)
        self.assertIn("system log failed", err)

    def test_syslog_not_called_when_clean(self):
        run("init", str(self.root), "-b", self.base)
        with mock.patch.object(hashwatch, "send_system_log") as m:
            run("check", str(self.root), "-b", self.base, "--syslog")
        m.assert_not_called()

    def test_watch_rejects_non_http_webhook(self):
        run("init", str(self.root), "-b", self.base)
        code, _, err = run("watch", str(self.root), "-b", self.base,
                           "--webhook", "file:///etc/passwd", "--count", "1")
        self.assertEqual(code, 2)
        self.assertIn("http", err)

    # ---- regression tests: signature bypasses, blind spots, crashes

    def edit_baseline(self, fn):
        data = json.loads(Path(self.base).read_text())
        fn(data)
        Path(self.base).write_text(json.dumps(data))

    def test_removing_signature_is_rejected(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        run("init", str(self.root), "-b", self.base)
        for strip in (lambda d: d.update(hmac=None), lambda d: d.pop("hmac")):
            self.edit_baseline(strip)
            for cmd in (["check"], ["accept"], ["watch", "--count", "1"]):
                code, _, err = run(*cmd, str(self.root), "-b", self.base)
                self.assertEqual(code, 2, cmd)
                self.assertIn("not signed", err)

    def test_every_baseline_field_is_signed(self):
        os.environ["HASHWATCH_KEY"] = "s3cret"
        for field, value in (("excludes", ["shell.php"]), ("root", "/x"), ("created", "x")):
            run("init", str(self.root), "-b", self.base)
            self.edit_baseline(lambda d: d.update({field: value}))
            code, _, err = run("check", str(self.root), "-b", self.base)
            self.assertEqual(code, 2, field)
            self.assertIn("HMAC does not match", err)

    def test_nothing_is_ignored_by_default(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "evil.pyc").write_text("x")
        (self.root / "sub" / hashwatch.DEFAULT_BASELINE).write_text("x")
        (self.root / ".git" / "hooks").mkdir(parents=True)
        (self.root / ".git" / "hooks" / "post-commit").write_text("x")
        _, out, _ = run("check", str(self.root), "-b", self.base, "--json")
        self.assertEqual(json.loads(out)["changes"]["added"],
                         [".git/hooks/post-commit", "evil.pyc", "sub/hashwatch-baseline.json"])

    def test_own_baseline_and_log_inside_folder_are_not_reported(self):
        base, log = str(self.root / "mine.json"), str(self.root / "events.jsonl")
        run("init", str(self.root), "-b", base)
        self.assertEqual(run("check", str(self.root), "-b", base)[0], 0)
        run("init", str(self.root), "-b", base)  # the baseline file exists this time
        (self.root / "new.txt").write_text("x")
        for _ in range(2):
            _, out, _ = run("check", str(self.root), "-b", base, "--log", log, "--json")
            self.assertEqual(json.loads(out)["changes"]["added"], ["new.txt"])

    def test_new_directory_link_is_reported(self):
        run("init", str(self.root), "-b", self.base)
        target, link = Path(self.tmp.name) / "outside", self.root / "link"
        target.mkdir()
        (target / "secret.txt").write_text("x")
        if os.name == "nt":  # junctions need no special rights
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)
        _, out, _ = run("check", str(self.root), "-b", self.base, "--json")
        self.assertEqual(json.loads(out)["changes"]["added"], ["link"])

    def test_file_symlink_added_and_retargeted(self):
        link = self.root / "link.txt"
        try:
            link.symlink_to(self.root / "index.html")
        except OSError:
            self.skipTest("creating symlinks is not permitted here")
        run("init", str(self.root), "-b", self.base)
        link.unlink()
        link.symlink_to(self.root / "debug.log")
        _, out, _ = run("check", str(self.root), "-b", self.base, "--json")
        self.assertEqual([m["path"] for m in json.loads(out)["changes"]["modified"]], ["link.txt"])

    def test_unreadable_file_is_not_called_deleted_or_clean(self):
        run("init", str(self.root), "-b", self.base)
        before = Path(self.base).read_text()
        real = hashwatch.sha256_file

        def deny(path):
            if Path(path).name == "index.html":
                raise PermissionError(13, "Permission denied")
            return real(path)

        with mock.patch.object(hashwatch, "sha256_file", deny):
            code, out, _ = run("check", str(self.root), "-b", self.base, "--json")
            accepted = run("accept", str(self.root), "-b", self.base)[0]
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["changes"]["deleted"], [])
        self.assertEqual(len(json.loads(out)["unreadable"]), 1)
        self.assertEqual(accepted, 2)
        self.assertEqual(Path(self.base).read_text(), before)

    def test_unprintable_filename_does_not_crash_piped_output(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "\u65e5\u672c.txt").write_text("x")
        r = subprocess.run([sys.executable, hashwatch.__file__, "check", str(self.root),
                            "-b", self.base], capture_output=True,
                           env={**os.environ, "PYTHONIOENCODING": "cp1252"})
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertIn(b"1 added", r.stdout)

    def test_log_failure_is_a_warning(self):
        run("init", str(self.root), "-b", self.base)
        (self.root / "new.txt").write_text("x")
        code, out, err = run("check", str(self.root), "-b", self.base,
                             "--log", str(Path(self.tmp.name) / "no" / "log.jsonl"))
        self.assertEqual(code, 1)
        self.assertIn("new.txt", out)
        self.assertIn("could not write log", err)

    def test_failures_exit_2_not_1(self):
        bad = str(Path(self.tmp.name) / "no" / "base.json")
        self.assertEqual(run("init", str(self.root), "-b", bad)[0], 2)
        for junk in ("[]", "not json", '{"version": 1, "files": {}}'):
            Path(self.base).write_text(junk)
            self.assertEqual(run("check", str(self.root), "-b", self.base)[0], 2, junk)

    def test_webhook_payload_matches_the_service(self):
        diff = {"added": ["@everyone.php"] + ["x" * 300] * 9, "deleted": [],
                "modified": [], "permissions": []}
        discord = hashwatch.webhook_payload("https://discord.com/api/webhooks/1/a", self.root, diff)
        self.assertIn("@everyone.php", discord["content"])
        self.assertLessEqual(len(discord["content"]), 2000)
        self.assertEqual(discord["allowed_mentions"], {"parse": []})
        slack = hashwatch.webhook_payload("https://hooks.slack.com/services/x", self.root, diff)
        self.assertEqual(list(slack), ["text"])
        other = hashwatch.webhook_payload("https://notdiscord.com/hook", self.root, diff)
        self.assertEqual(other["changes"], diff)


if __name__ == "__main__":
    unittest.main()
