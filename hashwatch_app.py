#!/usr/bin/env python3
"""hashwatch desktop app for Windows and Linux (Tkinter, standard library only).

The first half is plain logic with no window, so it can be tested on its own.
The second half is the window. All hashing and signing is done by hashwatch.py.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import hashwatch

MAX_ROWS = 2000
MIN_INTERVAL = 5


# ----------------------------------------------------------------------- logic

@dataclass
class Result:
    """One finished check: everything needed to show it, or to accept it."""
    folder: Path
    key: bytes | None
    base: dict
    files: dict
    errors: dict
    diff: dict

    @property
    def changed(self) -> bool:
        return hashwatch.has_changes(self.diff)


def default_data_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "hashwatch"


def baseline_path(data_dir: Path, folder: Path) -> Path:
    """Each folder gets its own baseline, stored away from the folder itself."""
    full = os.path.normcase(os.path.realpath(folder))
    tag = hashlib.sha256(full.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    name = "".join(c if c.isascii() and c.isalnum() else "_" for c in Path(full).name)[:40]
    return data_dir / f"{name or 'root'}-{tag}.json"


def save_baseline(data_dir: Path, folder: Path, excludes: list[str],
                  key: bytes | None) -> tuple[int, dict]:
    if not folder.is_dir():
        raise ValueError(f"{folder} is not a folder")
    path = baseline_path(data_dir, folder)
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    files, errors = hashwatch.scan(folder, excludes, hashwatch.own_files(folder, str(path)))
    hashwatch.write_baseline(path, folder, files, excludes, key)
    return len(files), errors


def check_folder(data_dir: Path, folder: Path, key: bytes | None) -> Result:
    if not folder.is_dir():
        raise ValueError(f"{folder} is not a folder")
    path = baseline_path(data_dir, folder)
    try:
        base = hashwatch.read_baseline(path, key)
    except FileNotFoundError:
        raise ValueError("No baseline for this folder yet. Save one first.") from None
    files, errors, diff = hashwatch.rescan(folder, base, hashwatch.own_files(folder, str(path)))
    return Result(folder, key, base, files, errors, diff)


def accept_result(data_dir: Path, result: Result) -> int:
    """Trust exactly the snapshot that was shown.

    Scanning again here could silently trust a file that changed after the
    person looked at the list.
    """
    if result.errors:
        raise ValueError("Some files could not be read, so the baseline was not updated.")
    hashwatch.write_baseline(baseline_path(data_dir, result.folder), result.folder,
                             result.files, result.base["excludes"], result.key)
    return len(result.files)


def rows(result: Result) -> list[tuple[str, str, str]]:
    """(kind, path, details) for the results table."""
    d, out = result.diff, []
    out += [("Added", p, "New file") for p in d["added"]]
    for m in d["modified"]:
        old, new = m["old_size"], m["new_size"]
        out.append(("Modified", m["path"], "Link or file type changed" if None in (old, new)
                    else f"{old:,} → {new:,} bytes"))
    out += [("Deleted", p, "File is gone") for p in d["deleted"]]
    out += [("Permissions", p["path"], f"{p['old_mode']} → {p['new_mode']}")
            for p in d["permissions"]]
    out += [("Unreadable", p, why) for p, why in result.errors.items()]
    return out


def friendly(error: Exception) -> str:
    """hashwatch's messages are written for the command line."""
    text = str(error) or type(error).__name__
    for cli, app in (("set HASHWATCH_KEY to verify it", "enter the signing key to verify it"),
                     ("HASHWATCH_KEY is set", "a signing key was entered"),
                     ("run `init` again", "save a new baseline"),
                     ("`init` was run", "it was saved")):
        text = text.replace(cli, app)
    return text[:1].upper() + text[1:]


# ---------------------------------------------------------------------- window

THEMES = {
    "light": {
        "bg": "#f0f0f0", "field": "#ffffff", "button": "#fbfbfb", "hover": "#e5eef7",
        "text": "#1b1f24", "muted": "#8b9198", "border": "#c4c9cf", "select": "#cfe3f7",
        "banner": {"idle": ("#e8edf3", "#24313f"), "ok": ("#d9f2e0", "#14532d"),
                   "changed": ("#fde2e1", "#8a1c17"), "warn": ("#fdf0cf", "#6b4a00")},
        "rows": {"Added": "#166534", "Modified": "#8a5300", "Deleted": "#b3261e",
                 "Permissions": "#1d5b8f", "Unreadable": "#5f6368"},
    },
    "dark": {
        "bg": "#1b1f24", "field": "#242a31", "button": "#303841", "hover": "#3c4651",
        "text": "#e6e9ed", "muted": "#79838e", "border": "#46505b", "select": "#34506b",
        "banner": {"idle": ("#2a323b", "#dbe3ea"), "ok": ("#173a26", "#9be3b1"),
                   "changed": ("#4a1f1f", "#ffb4ab"), "warn": ("#453608", "#f7d774")},
        "rows": {"Added": "#6fd08c", "Modified": "#f0b35a", "Deleted": "#ff8a80",
                 "Permissions": "#7cb8f0", "Unreadable": "#a7b0ba"},
    },
}


def system_theme() -> str:
    """The computer's own light/dark setting; light when it can't be read."""
    try:
        if sys.platform == "win32":
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows"
                                r"\CurrentVersion\Themes\Personalize") as k:
                return "light" if winreg.QueryValueEx(k, "AppsUseLightTheme")[0] else "dark"
        out = subprocess.run(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
                             capture_output=True, text=True, timeout=2).stdout
        return "dark" if "dark" in out else "light"
    except (OSError, subprocess.SubprocessError):
        return "light"


def load_theme(data_dir: Path) -> str:
    try:
        theme = json.loads((data_dir / "settings.json").read_text(encoding="utf-8"))["theme"]
        if theme in ("light", "dark"):
            return theme
    except (OSError, ValueError, KeyError, TypeError):
        pass  # nothing saved yet, or the file is damaged
    return system_theme()


def save_theme(data_dir: Path, theme: str) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (data_dir / "settings.json").write_text(json.dumps({"theme": theme}), encoding="utf-8")
    except OSError:
        pass  # the choice just won't be remembered


def resource(name: str) -> str:
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), name)


class App:
    def __init__(self, root, data_dir: Path):
        import tkinter as tk
        from tkinter import filedialog, font, messagebox, ttk
        self.tk, self.ttk, self.filedialog, self.messagebox = tk, ttk, filedialog, messagebox
        self.root, self.data_dir = root, data_dir
        self.jobs: queue.Queue = queue.Queue()
        self.busy = self.watching = False
        self.result: Result | None = None
        self.last_alert = None
        self.timer = None
        self.theme = "light"

        self.folder = tk.StringVar()
        self.key = tk.StringVar()
        self.excludes = tk.StringVar()
        self.interval = tk.StringVar(value="30")

        root.title("hashwatch")
        try:
            self.icon = tk.PhotoImage(file=resource("icon.png"))
            root.iconphoto(True, self.icon)
        except tk.TclError:
            pass
        self.style = ttk.Style(root)
        self.light_base = "vista" if "vista" in self.style.theme_names() else "clam"
        base_font = font.nametofont("TkDefaultFont")
        self.row_height = base_font.metrics("linespace") + 8
        self.bold = base_font.copy()
        self.bold.configure(weight="bold", size=base_font.cget("size") + 2)
        self.banner_kind = "idle"
        self._build()
        self.folder.trace_add("write", lambda *_: self._folder_changed())
        self._folder_changed()
        self.apply_theme(load_theme(data_dir))
        root.update_idletasks()  # a fixed size, so long messages can't stretch the window
        width, height = root.winfo_reqwidth(), root.winfo_reqheight()
        root.geometry(f"{width}x{height}")
        root.minsize(width, min(height, 460))
        root.protocol("WM_DELETE_WINDOW", self.close)
        self._poll()

    def _build(self) -> None:
        tk, ttk = self.tk, self.ttk
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(5, weight=1)

        def label(row, text):
            ttk.Label(main, text=text).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=4)

        label(0, "Folder")
        self.folder_entry = ttk.Entry(main, textvariable=self.folder)
        self.folder_entry.grid(row=0, column=1, sticky="ew", pady=4)
        self.browse_btn = ttk.Button(main, text="Browse…", command=self.browse)
        self.browse_btn.grid(row=0, column=2, padx=(8, 0))
        label(1, "Signing key")
        self.key_entry = ttk.Entry(main, textvariable=self.key, show="•")
        self.key_entry.grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Label(main, text="Optional, never saved").grid(row=1, column=2, padx=(8, 0))
        label(2, "Skip files")
        self.excludes_entry = ttk.Entry(main, textvariable=self.excludes)
        self.excludes_entry.grid(row=2, column=1, sticky="ew", pady=4)
        ttk.Label(main, text="e.g. *.log, .git/*").grid(row=2, column=2, padx=(8, 0), sticky="w")

        bar = ttk.Frame(main)
        bar.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(10, 10))
        self.save_btn = ttk.Button(bar, text="Save baseline", command=self.save)
        self.check_btn = ttk.Button(bar, text="Check now", command=self.check)
        self.accept_btn = ttk.Button(bar, text="Accept changes", command=self.accept)
        self.watch_btn = ttk.Button(bar, text="Start watching", command=self.toggle_watch)
        for b in (self.save_btn, self.check_btn, self.accept_btn):
            b.pack(side="left", padx=(0, 8))
        ttk.Label(bar, text="seconds").pack(side="right")
        self.interval_box = ttk.Spinbox(bar, from_=MIN_INTERVAL, to=86400, width=6,
                                        textvariable=self.interval)
        self.interval_box.pack(side="right", padx=6)
        ttk.Label(bar, text="every").pack(side="right")
        self.watch_btn.pack(side="right", padx=(0, 8))

        self.banner = tk.Label(main, anchor="w", justify="left", padx=12, pady=10, font=self.bold)
        self.banner.grid(row=4, column=0, columnspan=3, sticky="ew")
        self.banner.bind("<Configure>",
                         lambda e: self.banner.configure(wraplength=max(e.width - 24, 100)))

        table = ttk.Frame(main)
        table.grid(row=5, column=0, columnspan=3, sticky="nsew", pady=(10, 0))
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(table, columns=("kind", "path", "info"), show="headings", height=9)
        for col, text, width, grow in (("kind", "Change", 110, False), ("path", "File", 360, True),
                                       ("info", "Details", 210, False)):
            self.tree.heading(col, text=text, anchor="w")
            self.tree.column(col, width=width, stretch=grow, anchor="w")
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")

        self.status = ttk.Label(main, text="")
        self.status.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self.status.bind("<Configure>",
                         lambda e: self.status.configure(wraplength=max(e.width - 8, 100)))
        self.theme_btn = ttk.Button(main, command=self.toggle_theme)
        self.theme_btn.grid(row=6, column=2, sticky="e", pady=(8, 0))

    # -- light and dark mode

    def toggle_theme(self) -> None:
        self.apply_theme("light" if self.theme == "dark" else "dark")
        save_theme(self.data_dir, self.theme)

    def apply_theme(self, name: str) -> None:
        self.theme, c, style = name, THEMES[name], self.style
        # Windows draws its native theme itself and ignores our colors, so dark
        # mode uses the "clam" theme, which can be recolored.
        base = self.light_base if name == "light" else "clam"
        style.theme_use(base)
        if base == "clam":
            style.configure(".", background=c["bg"], foreground=c["text"], bordercolor=c["border"],
                            lightcolor=c["bg"], darkcolor=c["bg"], troughcolor=c["bg"],
                            fieldbackground=c["field"], insertcolor=c["text"],
                            arrowcolor=c["text"], focuscolor=c["muted"],
                            selectbackground=c["select"], selectforeground=c["text"])
            style.map(".", foreground=[("disabled", c["muted"])])
            style.configure("TButton", background=c["button"], lightcolor=c["button"],
                            darkcolor=c["button"], padding=(8, 4))
            style.map("TButton", background=[("disabled", c["bg"]), ("active", c["hover"])],
                      lightcolor=[("disabled", c["bg"])], darkcolor=[("disabled", c["bg"])])
            for widget in ("TEntry", "TSpinbox"):
                style.configure(widget, padding=3, lightcolor=c["field"], background=c["button"])
                style.map(widget, fieldbackground=[("disabled", c["bg"])],
                          bordercolor=[("focus", c["muted"])], lightcolor=[("focus", c["field"])])
            style.configure("Treeview", background=c["field"], lightcolor=c["border"])
            style.map("Treeview", background=[("selected", c["select"])])
            style.configure("Treeview.Heading", background=c["button"], lightcolor=c["button"],
                            darkcolor=c["button"], padding=3)
            style.map("Treeview.Heading", background=[("active", c["hover"])])
            style.configure("TScrollbar", background=c["button"], gripcount=0)
            style.map("TScrollbar", background=[("disabled", c["bg"]), ("active", c["hover"])],
                      arrowcolor=[("disabled", c["muted"])])
        style.configure("Treeview", rowheight=self.row_height)
        self.root.configure(background=style.lookup("TFrame", "background") or c["bg"])
        for kind, color in c["rows"].items():
            self.tree.tag_configure(kind, foreground=color)
        self.show(self.banner_kind, self.banner.cget("text"))
        self.theme_btn.configure(text="Light mode" if name == "dark" else "Dark mode")
        self._color_title_bar(name == "dark")

    def _color_title_bar(self, dark: bool) -> None:
        if sys.platform != "win32":
            return  # on Linux the desktop draws the title bar
        import ctypes
        try:
            self.root.update_idletasks()
            user32 = ctypes.windll.user32
            user32.GetParent.restype = ctypes.c_void_p
            window = ctypes.c_void_p(user32.GetParent(ctypes.c_void_p(self.root.winfo_id())))
            value = ctypes.c_int(dark)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(  # 20: use the dark title bar
                window, 20, ctypes.byref(value), ctypes.sizeof(value))
        except (AttributeError, OSError):
            pass

    # -- small helpers

    def show(self, kind: str, text: str) -> None:
        self.banner_kind = kind
        bg, fg = THEMES[self.theme]["banner"][kind]
        self.banner.configure(text=text, background=bg, foreground=fg)

    def path(self) -> Path:
        return Path(self.folder.get().strip())

    def key_bytes(self) -> bytes | None:
        return self.key.get().encode() or None

    def has_baseline(self) -> bool:
        return bool(self.folder.get().strip()) and baseline_path(self.data_dir, self.path()).exists()

    def refresh_buttons(self) -> None:
        def enable(widget, on):
            widget.state(["!disabled" if on else "disabled"])
        free = not self.busy and not self.watching
        ready = bool(self.folder.get().strip()) and self.path().is_dir()
        saved = ready and self.has_baseline()
        for w in (self.folder_entry, self.browse_btn, self.key_entry, self.excludes_entry,
                  self.interval_box):
            enable(w, free)
        enable(self.save_btn, free and ready)
        enable(self.check_btn, free and saved)
        enable(self.accept_btn, free and self.result is not None
               and self.result.changed and not self.result.errors)
        enable(self.watch_btn, self.watching or (free and saved))
        self.watch_btn.configure(text="Stop watching" if self.watching else "Start watching")

    def _clear(self) -> None:
        self.result = None
        self.tree.delete(*self.tree.get_children())
        self.root.title("hashwatch")

    def _folder_changed(self) -> None:
        self._clear()
        self.status.configure(text="")
        if not self.folder.get().strip():
            self.show("idle", "Choose a folder to protect.")
        elif not self.path().is_dir():
            self.show("idle", "That folder doesn't exist.")
        elif self.has_baseline():
            self.show("idle", "This folder has a saved baseline. Check it to look for changes.")
        else:
            self.show("idle", "No baseline yet. Save one while you know the files are good.")
        self.refresh_buttons()

    # -- background work: the window never freezes while files are hashed

    def run(self, work, done) -> None:
        self.busy = True
        self.refresh_buttons()

        def job():
            try:
                self.jobs.put((done, work(), None))
            except Exception as e:
                self.jobs.put((done, None, e))
        threading.Thread(target=job, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                done, value, error = self.jobs.get_nowait()
                self.busy = False
                if error:
                    self._failed(error)
                else:
                    done(value)
                self.refresh_buttons()
        except queue.Empty:
            pass
        self.poll_timer = self.root.after(80, self._poll)

    def _failed(self, error: Exception) -> None:
        was_watching = self.watching
        self._stop_watch()
        self._clear()
        self.show("changed", ("Watching stopped. " if was_watching else "") + friendly(error))
        self.status.configure(text="")
        if was_watching:
            self.root.bell()

    # -- buttons

    def browse(self) -> None:
        chosen = self.filedialog.askdirectory(parent=self.root, title="Choose a folder to protect")
        if chosen:
            self.folder.set(str(Path(chosen)))

    def save(self) -> None:
        if self.has_baseline() and not self.messagebox.askyesno(
                "Replace baseline?", "This folder already has a baseline.\n\nReplacing it trusts "
                "every file as it is now, and you will no longer see earlier changes.",
                icon="warning", default="no", parent=self.root):
            return
        folder, key = self.path(), self.key_bytes()
        excludes = [p.strip() for p in self.excludes.get().split(",") if p.strip()]
        self._clear()
        self.show("idle", "Saving baseline…")

        def done(value):
            count, errors = value
            signed = "signed" if key else "not signed"
            if errors:
                self.show("warn", f"Baseline saved ({signed}), but {len(errors)} path(s) "
                                  "could not be read.")
                for p, why in list(errors.items())[:MAX_ROWS]:
                    self.tree.insert("", "end", values=("Unreadable", p, why), tags=("Unreadable",))
            else:
                self.show("ok", f"Baseline saved: {count:,} file(s), {signed}.")
            self.status.configure(text=f"Stored in {self.data_dir}")
        self.run(lambda: save_baseline(self.data_dir, folder, excludes, key), done)

    def check(self) -> None:
        folder, key = self.path(), self.key_bytes()
        if not self.watching:
            self._clear()
            self.show("idle", "Checking…")
        self.run(lambda: check_folder(self.data_dir, folder, key), self._show_result)

    def _show_result(self, result: Result) -> None:
        self._clear()
        self.result = result
        table = rows(result)
        for row in table[:MAX_ROWS]:
            self.tree.insert("", "end", values=row, tags=(row[0],))
        n = sum(len(v) for v in result.diff.values())
        if result.changed:
            self.show("changed", f"{n:,} change(s) found.")
            self.root.title(f"({n}) hashwatch")
        elif result.errors:
            self.show("warn", f"No changes seen, but {len(result.errors)} path(s) "
                              "could not be checked.")
        else:
            self.show("ok", f"No changes. {len(result.files):,} file(s) match the baseline.")

        notes = [f"Checked {time.strftime('%H:%M:%S')}", f"baseline from {result.base['created']}",
                 "signature verified" if result.base.get("hmac") else "baseline is not signed"]
        if result.base["excludes"]:
            notes.append("skipping " + ", ".join(map(str, result.base["excludes"])))
        if len(table) > MAX_ROWS:
            notes.append(f"showing the first {MAX_ROWS:,} of {len(table):,}")
        self.status.configure(text="  ·  ".join(notes))

        if self.watching:
            alert = (result.diff, result.errors) if table else None
            if alert and alert != self.last_alert:
                self.root.bell()
            self.last_alert = alert
            self.timer = self.root.after(self.wait_ms, self.check)

    def accept(self) -> None:
        result = self.result
        n = sum(len(v) for v in result.diff.values())
        if not self.messagebox.askyesno(
                "Accept changes?", f"Trust the {n:,} change(s) in the list? They will no longer "
                "be reported.", icon="warning", default="no", parent=self.root):
            return

        def done(count):
            self._clear()
            self.show("ok", f"Baseline updated: {count:,} file(s) now trusted.")
        self.run(lambda: accept_result(self.data_dir, result), done)

    def toggle_watch(self) -> None:
        if self.watching:
            self._stop_watch()
            self.status.configure(text="Watching stopped.")
            self.refresh_buttons()
            return
        try:
            seconds = max(MIN_INTERVAL, int(self.interval.get()))
        except ValueError:
            seconds = 30
        self.interval.set(str(seconds))
        self.wait_ms, self.watching, self.last_alert = seconds * 1000, True, None
        self.show("idle", "Watching…")
        self.check()

    def _stop_watch(self) -> None:
        self.watching = False
        if self.timer:
            self.root.after_cancel(self.timer)
            self.timer = None

    def close(self) -> None:
        self._stop_watch()
        self.root.after_cancel(self.poll_timer)
        self.root.destroy()


def make_root():
    import tkinter as tk
    if sys.platform == "win32":  # sharp text on high-DPI screens
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    return tk.Tk()


def self_test() -> int:
    """Used on the packaged app: open the window and run one real check."""
    with tempfile.TemporaryDirectory() as tmp:
        site, data = Path(tmp, "site"), Path(tmp, "data")
        site.mkdir()
        (site / "a.txt").write_text("a")
        root = make_root()
        app = App(root, data)
        save_baseline(data, site, [], b"key")
        (site / "b.txt").write_text("b")
        app.folder.set(str(site))
        app.key.set("key")
        app.check()
        deadline = time.time() + 20
        while app.busy and time.time() < deadline:
            root.update()
            time.sleep(0.02)
        ok = app.result is not None and app.result.diff["added"] == ["b.txt"]
        for _ in range(2):  # both looks must work in the packaged app
            app.toggle_theme()
            root.update()
        app.close()
    return 0 if ok else 1


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return self_test()
    root = make_root()
    App(root, default_data_dir())
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
