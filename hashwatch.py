#!/usr/bin/env python3
"""hashwatch: a small file integrity monitor (FIM).

Take a SHA-256 snapshot ("baseline") of a folder, then check the folder
against it later to see which files were added, changed or deleted.

Uses only the Python standard library.

    python hashwatch.py init  <folder> [-b baseline.json] [-x PATTERN ...]
    python hashwatch.py check <folder> [-b baseline.json] [--json]

Exit codes for `check`: 0 = no changes, 1 = changes found, 2 = error.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

VERSION = 1
CHUNK = 1024 * 1024
DEFAULT_BASELINE = "hashwatch-baseline.json"
DEFAULT_EXCLUDES = [".git/*", "__pycache__/*", "*.pyc", DEFAULT_BASELINE]


# --------------------------------------------------------------------- hashing

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def is_excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(Path(rel).name, p)
               for p in patterns)


def scan(root: Path, excludes: list[str]) -> tuple[dict[str, dict], list[str]]:
    """Return ({relative_path: {sha256, size, mode}}, [unreadable paths])."""
    files: dict[str, dict] = {}
    errors: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if is_excluded(rel, excludes) or full.is_symlink():
                continue
            try:
                st = full.stat()
                files[rel] = {
                    "sha256": sha256_file(full),
                    "size": st.st_size,
                    "mode": oct(st.st_mode & 0o7777),
                }
            except OSError as e:
                errors.append(f"{rel}: {e.strerror or e}")
    return files, errors


# -------------------------------------------------------------------- baseline

def _seal(files: dict, key: bytes | None) -> str | None:
    """HMAC over the file table so a tampered baseline can be detected."""
    if not key:
        return None
    blob = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, blob, hashlib.sha256).hexdigest()


def get_key() -> bytes | None:
    k = os.environ.get("HASHWATCH_KEY")
    return k.encode() if k else None


def write_baseline(path: Path, root: Path, files: dict, excludes: list[str]) -> None:
    data = {
        "version": VERSION,
        "root": str(root.resolve()),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "excludes": excludes,
        "files": files,
        "hmac": _seal(files, get_key()),
    }
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def read_baseline(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("version") != VERSION or "files" not in data:
        raise ValueError("not a hashwatch baseline (or a newer version)")
    key = get_key()
    if data.get("hmac"):
        if not key:
            raise ValueError("baseline is signed: set HASHWATCH_KEY to verify it")
        if not hmac.compare_digest(data["hmac"], _seal(data["files"], key)):
            raise ValueError("baseline HMAC does not match: it was altered, "
                             "or the key is wrong")
    return data


# ---------------------------------------------------------------------- diff

def compare(old: dict, new: dict) -> dict[str, list]:
    added = sorted(set(new) - set(old))
    deleted = sorted(set(old) - set(new))
    modified, perms = [], []
    for rel in sorted(set(old) & set(new)):
        o, n = old[rel], new[rel]
        if o["sha256"] != n["sha256"]:
            modified.append({"path": rel, "old_size": o["size"], "new_size": n["size"]})
        elif o.get("mode") != n.get("mode"):
            perms.append({"path": rel, "old_mode": o.get("mode"), "new_mode": n.get("mode")})
    return {"added": added, "deleted": deleted, "modified": modified, "permissions": perms}


def has_changes(diff: dict) -> bool:
    return any(diff[k] for k in diff)


# ----------------------------------------------------------------------- CLI

COLORS = {"+": "\033[32m", "-": "\033[31m", "~": "\033[33m", "*": "\033[36m", "end": "\033[0m"}


def _c(sym: str, text: str, color: bool) -> str:
    return f"{COLORS[sym]}{text}{COLORS['end']}" if color else text


def print_report(diff: dict, color: bool) -> None:
    for rel in diff["added"]:
        print(_c("+", f"  + added     {rel}", color))
    for m in diff["modified"]:
        print(_c("~", f"  ~ modified  {m['path']}  ({m['old_size']} -> {m['new_size']} bytes)", color))
    for rel in diff["deleted"]:
        print(_c("-", f"  - deleted   {rel}", color))
    for p in diff["permissions"]:
        print(_c("*", f"  * mode      {p['path']}  ({p['old_mode']} -> {p['new_mode']})", color))
    n = sum(len(v) for v in diff.values())
    print(f"\n{n} change(s): {len(diff['added'])} added, {len(diff['modified'])} modified, "
          f"{len(diff['deleted'])} deleted, {len(diff['permissions'])} permission")


def cmd_init(args) -> int:
    root = Path(args.folder)
    if not root.is_dir():
        print(f"error: {root} is not a folder", file=sys.stderr)
        return 2
    excludes = DEFAULT_EXCLUDES + (args.exclude or [])
    files, errors = scan(root, excludes)
    write_baseline(Path(args.baseline), root, files, excludes)
    for e in errors:
        print(f"warning: could not read {e}", file=sys.stderr)
    signed = " (HMAC-signed)" if get_key() else ""
    print(f"Baseline saved to {args.baseline}{signed}: {len(files)} file(s) hashed.")
    return 0


def cmd_check(args) -> int:
    root = Path(args.folder)
    try:
        base = read_baseline(Path(args.baseline))
    except FileNotFoundError:
        print(f"error: no baseline at {args.baseline}; run `init` first", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"error: {root} is not a folder", file=sys.stderr)
        return 2

    files, errors = scan(root, base.get("excludes", DEFAULT_EXCLUDES))
    diff = compare(base["files"], files)

    if args.json:
        print(json.dumps({"baseline_created": base.get("created"), "changes": diff,
                          "unreadable": errors}, indent=2))
    else:
        print(f"Checking {root} against baseline from {base.get('created', '?')}\n")
        if has_changes(diff):
            print_report(diff, color=sys.stdout.isatty() and not args.no_color)
        else:
            print(f"No changes. {len(files)} file(s) match the baseline.")
        for e in errors:
            print(f"warning: could not read {e}", file=sys.stderr)
    return 1 if has_changes(diff) else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hashwatch", description="Small file integrity monitor.")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="hash a folder and save a baseline")
    i.add_argument("folder")
    i.add_argument("-b", "--baseline", default=DEFAULT_BASELINE)
    i.add_argument("-x", "--exclude", action="append", metavar="PATTERN",
                   help="glob to skip, e.g. -x '*.log' (repeatable)")
    i.set_defaults(func=cmd_init)

    c = sub.add_parser("check", help="compare a folder with its baseline")
    c.add_argument("folder")
    c.add_argument("-b", "--baseline", default=DEFAULT_BASELINE)
    c.add_argument("--json", action="store_true", help="machine-readable output")
    c.add_argument("--no-color", action="store_true")
    c.set_defaults(func=cmd_check)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
