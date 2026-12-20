# hashwatch: a small file integrity monitor

`hashwatch` takes a SHA-256 snapshot (a **baseline**) of a folder. Later it checks the folder against that snapshot and reports every file that was **added**, **modified**, **deleted**, or had its **permissions** changed.

This is the core idea behind host-based intrusion detection tools such as Tripwire, AIDE and OSSEC's syscheck. A typical use is spotting a defaced web page or a dropped web shell on a server.

Pure Python 3.9+, standard library only. One file, no installs.

## Quick start

```powershell
python hashwatch.py init  C:\path\to\website
python hashwatch.py check C:\path\to\website
```

```
Checking C:\path\to\website against baseline from 2026-12-20T11:23:40+0530

  + added     shell.php
  ~ modified  index.html  (12 -> 16 bytes)
  - deleted   js/app.js

3 change(s): 1 added, 1 modified, 1 deleted, 0 permission
```

## Commands

| Command | What it does |
|---|---|
| `init FOLDER` | Hash the folder and save a baseline |
| `check FOLDER` | Compare the folder with the baseline once |
| `watch FOLDER` | Re-check every N seconds and alert when something changes |
| `accept FOLDER` | After a change you approve, update the baseline to trust the current state |

## Options

| Option | Command | What it does |
|---|---|---|
| `-b FILE` | all | Baseline file path (default `hashwatch-baseline.json`) |
| `-x PATTERN` | `init` | Skip files matching a glob, e.g. `-x "*.log"` (repeatable; saved into the baseline) |
| `--json` | `check` | Machine-readable output for scripts and SIEM ingestion |
| `--no-color` | `check` | Plain output |
| `--log FILE` | `check`, `watch` | Append each detected change set as one JSON line (only when something changed) |
| `--syslog` | `check`, `watch` | Also write a warning to the **Windows Event Log** (Application, source `hashwatch`, ID 100) or the **Unix syslog** |
| `-i SECONDS` | `watch` | Check interval (default 30) |
| `--webhook URL` | `watch` | POST a JSON alert to an `http(s)` URL (works with Slack/Discord-style incoming webhooks) |

## Watch mode

```powershell
python hashwatch.py watch C:\path\to\website -i 10 --log alerts.jsonl --webhook https://example.com/hook
```

It alerts **once** per new set of changes, not on every loop. It prints `back to baseline` if the folder returns to the saved state. Stop it with Ctrl+C.

The webhook body looks like:

```json
{"text": "hashwatch: 1 change(s) in C:\\path\\to\\website",
 "changes": {"added": ["shell.php"], "deleted": [], "modified": [], "permissions": []}}
```

## System log (`--syslog`)

On Windows this runs the built-in `eventcreate` tool, and Windows must register the `hashwatch` source the first time. **Run one `--syslog` check from an Administrator PowerShell once**; after that, normal runs can write to it. Without that, hashwatch prints `warning: system log failed: ... Access is denied` and carries on, so a logging problem never hides the check result. On Linux and macOS it uses the standard `syslog` module. You'll find the entries in Event Viewer → Windows Logs → Application, or in `/var/log/syslog` and `journalctl -t hashwatch`.

The entry lists up to 10 paths per kind of change, for example: `hashwatch: 2 change(s) in C:\site. added: shell.php; modified: index.html`.

## Approving a change

When a change is expected (you deployed a new version), run `accept` so it stops being reported:

```powershell
python hashwatch.py accept C:\path\to\website
```

It prints what it is trusting, then rewrites the baseline. If the baseline is signed, set `HASHWATCH_KEY` first; `accept` refuses to run on a baseline it can't verify, so an attacker can't use it to launder their changes.

**Exit codes** (`check`): `0` no changes · `1` changes found · `2` error. This makes it easy to use in a scheduled task or CI job.

## Tamper-proof baselines (HMAC)

An attacker who can change your files may also edit the baseline to hide the change. To stop that, set a secret key before running `init`:

```powershell
$env:HASHWATCH_KEY = "a-long-random-secret"
python hashwatch.py init C:\path\to\website
```

The baseline is then sealed with an HMAC-SHA256. If anyone edits it, `check` refuses to trust it and exits with code `2`. Keep the key somewhere other than the monitored machine.

## How it works

1. **Walk** the folder (no symlinks followed) and hash every file in 1 MiB chunks, so large files use little memory.
2. **Store** path → `{sha256, size, mode}` as JSON. You can seal it with an HMAC if you want.
3. **Compare** a fresh scan with the stored table using set differences: new paths are *added*, missing paths are *deleted*, and paths whose hash differs are *modified*.

## Tests

```powershell
python -m unittest -v test_hashwatch
```

The 17 tests cover clean and changed checks, exclude patterns, forged and unsigned-key baselines, `accept` (including signed baselines), the JSON-lines log, `watch` with a real local webhook receiver, and `--syslog`. The `--syslog` tests mock the system call, so the tests never write to your real Event Log.

## Ideas to extend it

- Watch for changes live with filesystem events instead of polling.
- Compare file ownership as well as permissions.
