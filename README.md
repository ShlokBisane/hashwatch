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

## Options

| Option | Command | What it does |
|---|---|---|
| `-b FILE` | both | Baseline file path (default `hashwatch-baseline.json`) |
| `-x PATTERN` | `init` | Skip files matching a glob, e.g. `-x "*.log"` (repeatable; saved into the baseline) |
| `--json` | `check` | Machine-readable output for scripts and SIEM ingestion |
| `--no-color` | `check` | Plain output |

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

The 6 tests cover a clean check, detecting added, modified and deleted files, exclude patterns, catching a forged baseline, a signed baseline with no key, and a missing baseline.

## Ideas to extend it

- A `watch` mode that re-checks every N seconds and sends an alert to a webhook.
- Log to the Windows Event Log or syslog.
- An `accept` command that updates the baseline after an approved change.
