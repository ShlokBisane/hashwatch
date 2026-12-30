#!/usr/bin/env python3
"""hashwatch: a small file integrity monitor (FIM).

Take a SHA-256 snapshot ("baseline") of a folder, then check the folder
against it later to see which files were added, changed or deleted.

Uses only the Python standard library.

    python hashwatch.py init   <folder> [-b baseline.json] [-x PATTERN ...]
    python hashwatch.py check  <folder> [-b baseline.json] [--json]
                               [--log FILE] [--syslog]
    python hashwatch.py accept <folder> [-b baseline.json]
    python hashwatch.py watch  <folder> [-b baseline.json] [-i SECONDS]
                               [--webhook URL] [--log FILE] [--syslog]

Exit codes for `check`: 0 = no changes, 1 = changes found,
2 = error, or some files could not be checked.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import http.client
import json
import os
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = 2  # 2: the HMAC covers the whole baseline; links are recorded
CHUNK = 1024 * 1024
DEFAULT_BASELINE = "hashwatch-baseline.json"


# -------------------------------------------------------------------- scanning

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def is_excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], p)
               for p in patterns)


def is_link(path: str) -> bool:
    """Symlinks everywhere, plus directory junctions on Windows (Python 3.12+)."""
    return os.path.islink(path) or getattr(os.path, "isjunction", lambda p: False)(path)


def describe(path: str) -> dict:
    """What the baseline stores for one path. Links are recorded, never followed."""
    if is_link(path):
        return {"type": "link", "target": os.readlink(path)}
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):  # e.g. a named pipe: reading it could hang
        return {"type": "special", "mode": oct(st.st_mode & 0o7777)}
    return {"type": "file", "sha256": sha256_file(path), "size": st.st_size,
            "mode": oct(st.st_mode & 0o7777)}


def scan(root: Path, excludes: list[str],
         skip: frozenset = frozenset()) -> tuple[dict[str, dict], dict[str, str]]:
    """Return ({relative path: entry}, {unreadable relative path: reason})."""
    files: dict[str, dict] = {}
    errors: dict[str, str] = {}

    def rel_of(path: str) -> str:
        return Path(path).relative_to(root).as_posix()

    def on_walk_error(e: OSError) -> None:
        errors[rel_of(e.filename)] = e.strerror or str(e)

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_walk_error):
        links = [d for d in dirnames if is_link(os.path.join(dirpath, d))]
        # Don't descend into links: os.walk would follow Windows junctions.
        dirnames[:] = sorted(set(dirnames) - set(links))
        for name in sorted(filenames + links):
            full = os.path.join(dirpath, name)
            rel = rel_of(full)
            if is_excluded(rel, excludes) or os.path.normcase(rel) in skip:
                continue
            try:
                files[rel] = describe(full)
            except FileNotFoundError:
                continue  # deleted while we were scanning
            except OSError as e:
                errors[rel] = e.strerror or str(e)
    return files, errors


def own_files(root: Path, *paths: str | None) -> frozenset:
    """hashwatch's own baseline/log, when they sit inside the watched folder.

    Matched by exact location, so a file elsewhere with the same name is
    still reported.
    """
    base = os.path.realpath(root)
    found = set()
    for p in filter(None, paths):
        try:
            rel = os.path.relpath(os.path.realpath(p), base)
        except ValueError:  # on another drive
            continue
        if rel.split(os.sep)[0] != os.pardir:
            found.add(os.path.normcase(rel))
    return frozenset(found)


# -------------------------------------------------------------------- baseline

def _seal(data: dict, key: bytes) -> str:
    """HMAC over every baseline field except the HMAC itself."""
    signed = {k: v for k, v in data.items() if k != "hmac"}
    blob = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, blob, hashlib.sha256).hexdigest()


def get_key() -> bytes | None:
    k = os.environ.get("HASHWATCH_KEY")
    return k.encode() if k else None


def write_baseline(path: Path, root: Path, files: dict, excludes: list[str],
                   key: bytes | None) -> None:
    data = {
        "version": VERSION,
        "root": str(root.resolve()),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "excludes": excludes,
        "files": files,
    }
    data["hmac"] = _seal(data, key) if key else None
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def read_baseline(path: Path, key: bytes | None) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise ValueError("not a hashwatch baseline")
    if data.get("version") != VERSION:
        raise ValueError("baseline was made by a different hashwatch version; "
                         "check the folder is clean, then run `init` again")
    seal = data.get("hmac")
    if key and not seal:
        # Never skip this: deleting the signature would otherwise defeat it.
        raise ValueError("HASHWATCH_KEY is set but the baseline is not signed: the "
                         "signature was removed, or `init` was run without the key")
    if seal and not key:
        raise ValueError("baseline is signed: set HASHWATCH_KEY to verify it")
    if seal and not hmac.compare_digest(str(seal).encode(), _seal(data, key).encode()):
        raise ValueError("baseline HMAC does not match: it was altered, "
                         "or the key is wrong")
    return data


# ------------------------------------------------------------------------ diff

def _content(entry: dict) -> tuple:
    return entry.get("type"), entry.get("sha256"), entry.get("target")


def compare(old: dict, new: dict, unreadable=()) -> dict[str, list]:
    def unknown(rel: str) -> bool:  # it, or a folder above it, could not be read
        return any(rel == u or u == "." or rel.startswith(u + "/") for u in unreadable)

    added = sorted(set(new) - set(old))
    deleted = sorted(r for r in set(old) - set(new) if not unknown(r))
    modified, perms = [], []
    for rel in sorted(set(old) & set(new)):
        o, n = old[rel], new[rel]
        if _content(o) != _content(n):
            modified.append({"path": rel, "old_size": o.get("size"), "new_size": n.get("size")})
        elif o.get("mode") != n.get("mode"):
            perms.append({"path": rel, "old_mode": o.get("mode"), "new_mode": n.get("mode")})
    return {"added": added, "deleted": deleted, "modified": modified, "permissions": perms}


def has_changes(diff: dict) -> bool:
    return any(diff.values())


def rescan(root: Path, base: dict, skip: frozenset) -> tuple[dict, dict, dict]:
    """Scan now and compare with the baseline: (files, errors, diff)."""
    files, errors = scan(root, base["excludes"], skip)
    old = {r: e for r, e in base["files"].items() if os.path.normcase(r) not in skip}
    return files, errors, compare(old, files, errors)


# ---------------------------------------------------------------------- alerts

def warn(msg: str) -> None:
    print(f"warning: {msg}", file=sys.stderr)


def warn_unreadable(errors: dict[str, str]) -> None:
    for rel, reason in errors.items():
        warn(f"could not read {rel}: {reason}")


def summarize(root: Path, diff: dict, limit: int = 10) -> str:
    n = sum(len(v) for v in diff.values())
    parts = []
    for label, items in (("added", diff["added"]),
                         ("modified", [m["path"] for m in diff["modified"]]),
                         ("deleted", diff["deleted"]),
                         ("mode", [p["path"] for p in diff["permissions"]])):
        if items:
            more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
            parts.append(f"{label}: {', '.join(items[:limit])}{more}")
    return f"hashwatch: {n} change(s) in {root}. " + "; ".join(parts)


def log_event(path: str, root: Path, diff: dict) -> None:
    """Append one JSON line per detected change set (easy to ship to a SIEM)."""
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "root": str(root), "changes": diff}
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError as e:
        warn(f"could not write log: {e}")


def send_system_log(root: Path, diff: dict) -> None:
    """Warning entry in the Windows Event Log (Application) or the Unix syslog."""
    msg = summarize(root, diff)
    try:
        if sys.platform == "win32":
            # Arguments are passed as a list (no shell). eventcreate is an
            # administrator tool, so this needs an elevated prompt.
            r = subprocess.run(["eventcreate", "/L", "APPLICATION", "/T", "WARNING",
                                "/SO", "hashwatch", "/ID", "100", "/D", msg[:2000]],
                               capture_output=True, text=True, timeout=15)
            if r.returncode != 0:
                detail = (r.stdout + r.stderr).strip().splitlines()
                raise OSError(detail[-1] if detail else f"eventcreate exit {r.returncode}")
        else:
            import syslog
            syslog.openlog("hashwatch")
            syslog.syslog(syslog.LOG_WARNING, msg)
            syslog.closelog()
    except (OSError, subprocess.SubprocessError, ImportError) as e:
        warn(f"system log failed: {e}")


def webhook_payload(url: str, root: Path, diff: dict) -> dict:
    """Discord wants `content`, Slack wants `text`; anything else gets the full diff."""
    host = urllib.parse.urlparse(url).hostname or ""
    msg = summarize(root, diff)
    if host in ("discord.com", "discordapp.com"):
        # A file called "@everyone" must not ping the whole server.
        return {"content": msg[:2000], "allowed_mentions": {"parse": []}}
    if host == "hooks.slack.com":
        return {"text": msg}
    return {"text": msg, "changes": diff}


def send_webhook(url: str, root: Path, diff: dict) -> None:
    body = json.dumps(webhook_payload(url, root, diff)).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "hashwatch"})
    try:
        urllib.request.urlopen(req, timeout=10).close()
    except (OSError, ValueError, http.client.HTTPException) as e:
        warn(f"webhook failed: {e}")


def send_alerts(args, root: Path, diff: dict) -> None:
    if args.log:
        log_event(args.log, root, diff)
    if args.syslog:
        send_system_log(root, diff)
    if getattr(args, "webhook", None):
        send_webhook(args.webhook, root, diff)


# ------------------------------------------------------------------------- CLI

COLORS = {"+": "\033[32m", "-": "\033[31m", "~": "\033[33m", "*": "\033[36m", "end": "\033[0m"}


def _c(sym: str, text: str, color: bool) -> str:
    return f"{COLORS[sym]}{text}{COLORS['end']}" if color else text


def print_report(diff: dict, color: bool) -> None:
    for rel in diff["added"]:
        print(_c("+", f"  + added     {rel}", color))
    for m in diff["modified"]:
        sizes = (m["old_size"], m["new_size"])
        note = "link or file type changed" if None in sizes else "{} -> {} bytes".format(*sizes)
        print(_c("~", f"  ~ modified  {m['path']}  ({note})", color))
    for rel in diff["deleted"]:
        print(_c("-", f"  - deleted   {rel}", color))
    for p in diff["permissions"]:
        print(_c("*", f"  * mode      {p['path']}  ({p['old_mode']} -> {p['new_mode']})", color))
    n = sum(len(v) for v in diff.values())
    print(f"\n{n} change(s): {len(diff['added'])} added, {len(diff['modified'])} modified, "
          f"{len(diff['deleted'])} deleted, {len(diff['permissions'])} permission", flush=True)


def fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 2


def load(args) -> tuple[Path, dict]:
    """The folder and its verified baseline. Raises ValueError with a clear message."""
    root = Path(args.folder)
    if not root.is_dir():
        raise ValueError(f"{root} is not a folder")
    try:
        return root, read_baseline(Path(args.baseline), get_key())
    except FileNotFoundError:
        raise ValueError(f"no baseline at {args.baseline}; run `init` first") from None


def cmd_init(args) -> int:
    root = Path(args.folder)
    if not root.is_dir():
        return fail(f"{root} is not a folder")
    excludes = args.exclude or []
    files, errors = scan(root, excludes, own_files(root, args.baseline))
    write_baseline(Path(args.baseline), root, files, excludes, get_key())
    warn_unreadable(errors)
    signed = " (HMAC-signed)" if get_key() else ""
    print(f"Baseline saved to {args.baseline}{signed}: {len(files)} file(s) recorded.")
    return 0


def cmd_check(args) -> int:
    root, base = load(args)
    files, errors, diff = rescan(root, base, own_files(root, args.baseline, args.log))
    changed = has_changes(diff)

    if args.json:
        print(json.dumps({"baseline_created": base["created"], "changes": diff,
                          "unreadable": [f"{r}: {why}" for r, why in errors.items()]}, indent=2))
    else:
        print(f"Checking {root} against baseline from {base['created']}\n")
        if changed:
            print_report(diff, color=sys.stdout.isatty() and not args.no_color)
        elif errors:
            print(f"No changes in the {len(files)} file(s) that could be read, "
                  f"but {len(errors)} path(s) could not be checked.")
        else:
            print(f"No changes. {len(files)} file(s) match the baseline.")
        warn_unreadable(errors)
    if changed:
        send_alerts(args, root, diff)
        return 1
    return 2 if errors else 0


def cmd_accept(args) -> int:
    """Re-baseline after a change you approve. Needs the key if the baseline is signed."""
    root, base = load(args)
    files, errors, diff = rescan(root, base, own_files(root, args.baseline))
    if errors:
        warn_unreadable(errors)
        return fail("baseline not updated, because some files could not be read")
    if not has_changes(diff):
        print("Nothing to accept: the folder already matches the baseline.")
        return 0
    print_report(diff, color=False)
    write_baseline(Path(args.baseline), root, files, base["excludes"], get_key())
    print(f"\nBaseline updated: {len(files)} file(s) now trusted.")
    return 0


def cmd_watch(args) -> int:
    """Re-check every N seconds; alert once per new set of changes."""
    if args.webhook and urllib.parse.urlparse(args.webhook).scheme not in ("http", "https"):
        return fail("--webhook must be an http:// or https:// URL")
    if args.interval <= 0:
        return fail("--interval must be greater than 0")
    root, base = load(args)
    skip = own_files(root, args.baseline, args.log)
    color = sys.stdout.isatty()
    print(f"Watching {root} every {args.interval:g}s. Ctrl+C to stop.", flush=True)
    last_diff, last_errors, checks = None, {}, 0
    try:
        while True:
            _, errors, diff = rescan(root, base, skip)
            current = diff if has_changes(diff) else None
            stamp = time.strftime("%H:%M:%S")
            if errors != last_errors:
                warn_unreadable(errors)
            if current and current != last_diff:
                print(f"[{stamp}] CHANGES DETECTED", flush=True)
                print_report(diff, color)
                send_alerts(args, root, diff)
            elif last_diff and not current and not errors:
                print(f"[{stamp}] back to baseline", flush=True)
            last_diff, last_errors = current, errors
            checks += 1
            if args.count and checks >= args.count:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hashwatch", description="Small file integrity monitor.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def command(name: str, func, help: str, alerts: bool = False) -> argparse.ArgumentParser:
        c = sub.add_parser(name, help=help)
        c.add_argument("folder")
        c.add_argument("-b", "--baseline", default=DEFAULT_BASELINE)
        if alerts:
            c.add_argument("--log", metavar="FILE",
                           help="append detected changes to a JSON-lines file")
            c.add_argument("--syslog", action="store_true",
                           help="also write a warning to the Windows Event Log "
                                "(needs administrator) or Unix syslog")
        c.set_defaults(func=func)
        return c

    i = command("init", cmd_init, "hash a folder and save a baseline")
    i.add_argument("-x", "--exclude", action="append", metavar="PATTERN",
                   help="glob to skip, e.g. -x '*.log' (repeatable)")

    c = command("check", cmd_check, "compare a folder with its baseline", alerts=True)
    c.add_argument("--json", action="store_true", help="machine-readable output")
    c.add_argument("--no-color", action="store_true")

    command("accept", cmd_accept, "trust the folder's current state (update the baseline)")

    w = command("watch", cmd_watch, "re-check on an interval and alert on changes", alerts=True)
    w.add_argument("-i", "--interval", type=float, default=30, metavar="SECONDS")
    w.add_argument("--webhook", metavar="URL", help="POST a JSON alert to this http(s) URL")
    w.add_argument("--count", type=int, default=0, help=argparse.SUPPRESS)  # for tests
    return p


def main(argv: list[str] | None = None) -> int:
    # A filename the console can't display must not crash the report.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as e:
        return fail(str(e))
    except Exception as e:  # Python would exit 1, which means "changes found"
        return fail(f"unexpected {type(e).__name__}: {e}")


if __name__ == "__main__":
    sys.exit(main())
