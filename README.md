# hashwatch: a small file integrity monitor

`hashwatch` takes a SHA-256 snapshot (a **baseline**) of a folder. Later it checks the folder against that snapshot and reports every file that was **added**, **modified**, **deleted**, or had its **permissions** changed.

This is the core idea behind host-based intrusion detection tools such as Tripwire, AIDE and OSSEC's syscheck. A typical use is spotting a defaced web page or a dropped web shell on a server.

It comes as a **desktop app for Windows and Linux** and as a command-line tool. Both use the same code, written with only Python's standard library.

## Download

| System | Download | How to start it |
|---|---|---|
| **Windows** 10/11 (64-bit) | [**hashwatch-windows.zip**](https://github.com/ShlokBisane/hashwatch/raw/main/downloads/hashwatch-windows.zip) | Unzip it, then double-click `hashwatch.exe` |
| **Linux** (64-bit Intel/AMD) | [**hashwatch-linux.zip**](https://github.com/ShlokBisane/hashwatch/raw/main/downloads/hashwatch-linux.zip) | Unzip it, then run `./hashwatch` in that folder |

You don't need to install Python or anything else. The app isn't code-signed, so Windows may say "unknown publisher" the first time: choose **More info → Run anyway** if you trust this download. If Linux says "permission denied", run `chmod +x hashwatch` once.

## Desktop app

| Light mode | Dark mode |
|---|---|
| ![The hashwatch window in light mode, listing an added, a modified and a deleted file](docs/app.png) | ![The same window in dark mode](docs/app-dark.png) |

1. Choose a folder and click **Save baseline** while you know the files are good.
2. Click **Check now** at any time, or **Start watching** to check every few seconds. It beeps when something new changes.
3. If the changes are yours, click **Accept changes**. It trusts exactly the list you were shown; anything that changed after that is reported next time.

The app starts in light or dark mode to match your computer (on Linux, if your desktop uses the GNOME setting). The button in the bottom corner switches between them, and your choice is remembered.

Baselines are kept away from the watched folder, in `%LOCALAPPDATA%\hashwatch` on Windows and `~/.local/share/hashwatch` on Linux. The signing key is never saved, so you type it each time. The app and the command line keep separate baselines.

**Run it from source** (Python 3.9+; on Debian or Ubuntu, install `python3-tk` first):

```
python hashwatch_app.py
```

**Build a single-file app** that doesn't need Python. Each system has to build its own version:

```
python -m pip install pyinstaller
python -m PyInstaller --onefile --windowed --name hashwatch --icon icon.ico --add-data "icon.png;." hashwatch_app.py
```

On Linux, write `icon.png:.` instead of `icon.png;.`. The result is in `dist/`.

## Command line: quick start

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
| `-x PATTERN` | `init` | Skip files matching a glob, e.g. `-x "*.log"` (repeatable; saved into the baseline). Nothing is skipped by default |
| `--json` | `check` | Machine-readable output for scripts and SIEM ingestion |
| `--no-color` | `check` | Plain output |
| `--log FILE` | `check`, `watch` | Append each detected change set as one JSON line (only when something changed) |
| `--syslog` | `check`, `watch` | Also write a warning to the **Windows Event Log** (Application, source `hashwatch`, ID 100) or the **Unix syslog**. Needs administrator on Windows |
| `-i SECONDS` | `watch` | Check interval (default 30) |
| `--webhook URL` | `watch` | POST a JSON alert to an `http(s)` URL (uses the Slack or Discord format for their webhook URLs) |

## Watch mode

```powershell
python hashwatch.py watch C:\path\to\website -i 10 --log alerts.jsonl --webhook https://example.com/hook
```

It alerts **once** per new set of changes, not on every loop. It prints `back to baseline` if the folder returns to the saved state. Stop it with Ctrl+C.

The webhook body looks like:

```json
{"text": "hashwatch: 1 change(s) in C:\\path\\to\\website. added: shell.php",
 "changes": {"added": ["shell.php"], "deleted": [], "modified": [], "permissions": []}}
```

For `hooks.slack.com` URLs it sends only `text`. For `discord.com` URLs it sends `content` with mentions turned off, so a file named `@everyone` can't ping a server. These formats haven't been tried against the live services.

## System log (`--syslog`)

On Windows this runs the built-in `eventcreate` tool, which is for administrators, so **run hashwatch from an Administrator PowerShell** when you use `--syslog`. Without that, it prints `warning: system log failed: ... Access is denied` and carries on, so a logging problem never hides the check result. On Linux and macOS it uses the standard `syslog` module. You'll find the entries in Event Viewer → Windows Logs → Application, or in your system's syslog.

The entry lists up to 10 paths per kind of change, for example: `hashwatch: 2 change(s) in C:\site. added: shell.php; modified: index.html`.

## Approving a change

When a change is expected (you deployed a new version), run `accept` so it stops being reported:

```powershell
python hashwatch.py accept C:\path\to\website
```

It prints what it is trusting, then rewrites the baseline. If the baseline is signed, set `HASHWATCH_KEY` first; `accept` refuses to run on a baseline it can't verify, so an attacker can't use it to launder their changes.

**Exit codes** (`check`): `0` no changes · `1` changes found · `2` error, or some files could not be read. This makes it easy to use in a scheduled task or CI job.

## Signed baselines (HMAC)

An attacker who can change your files may also edit the baseline to hide the change. To detect that, set a secret key before running `init`:

```powershell
$env:HASHWATCH_KEY = "a-long-random-secret"
python hashwatch.py init C:\path\to\website
```

The whole baseline, including the exclude list, is then sealed with an HMAC-SHA256. With the key set, `check`, `watch` and `accept` refuse a baseline that was edited **or whose signature was removed**, and exit with code `2`. Always set the key when you check.

**What this doesn't protect against:**
- An attacker who can read the key can sign a forged baseline. Keep the key, and ideally the baseline, off the monitored machine.
- An attacker who can replace `hashwatch.py` or Python itself can make it report anything.
- An older baseline signed with the same key still verifies, so an attacker with a copy could put it back. The `created` time in the report helps you spot that.

## How it works

1. **Walk** the folder and hash every file in 1 MiB chunks, so large files use little memory. Links are recorded with their target, but never followed. (On Windows, spotting directory junctions needs Python 3.12 or newer.)
2. **Store** path → `{type, sha256, size, mode}` as JSON. You can seal it with an HMAC if you want.
3. **Compare** a fresh scan with the stored table using set differences: new paths are *added*, missing paths are *deleted*, and paths whose hash or link target differs are *modified*. Files that can't be read are listed as unreadable, not as deleted.

hashwatch leaves out its own baseline and `--log` file by exact location. Keep the log outside the watched folder if you can: a run without `--log` treats it as an ordinary file. For a git repository, add `-x ".git/*"` if you don't want to see git's own files, but note that this also hides changes to git hooks.

## Ideas to extend it

- Watch for changes live with filesystem events instead of polling.
- Compare file ownership as well as permissions.
