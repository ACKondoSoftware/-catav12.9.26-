#!/usr/bin/env python3
"""
catav 0.1 — a small, honest antivirus shell styled after Malwarebytes.

Heuristic + SHA-256 + optional YARA. NOT a replacement for Defender.
600x400, centered. Tkinter only.

Signatures are a local SQLite table. PULL FROM MALWAREBAZAAR fills it
from the public recent-CSV feed, no API key needed.

Hashing: full file up to 256 MB so hashes match published values.
Above that the file is not hashed and is marked unverified rather
than silently mismatching.

Optional deps: `pefile` (entropy), `yara-python` (rules in ./rules).
"""
import os
import io
import csv
import uuid
import queue
import sqlite3
import contextlib
import shutil
import hashlib
import threading
import pathlib
import urllib.request
import tkinter as tk
from tkinter import font as tkfont, messagebox

VERSION = "0.1"
TITLE = f"catav {VERSION}"

W, H = 600, 400

# Malwarebytes-inspired palette
BG      = "#0b111e"   # deep navy page
SURF    = "#141c2e"   # card surface
LINE    = "#1f2a40"   # hairlines / hover
TEXT    = "#e8eefc"   # primary
DIM     = "#8291ad"   # secondary
FAINT   = "#4b5673"   # tertiary
BLUE    = "#0a84ff"   # Malwarebytes primary
BLUE_HI = "#3d9fff"
GREEN   = "#22c55e"
RED     = "#ef4444"
BTN_BG  = "#000000"   # buttons: black background, blue text
BTN_HOV = "#0d1526"   # button hover
HDR     = "#070b14"   # HUD header strip

# HUD geometry (progress bar + scan button share this span)
BAR_X, BAR_W = 24, 558

BASE = pathlib.Path.home() / ".catav"
QUAR = BASE / "quarantine"
DB = BASE / "catav.sqlite"
RULES = pathlib.Path(__file__).resolve().parent / "rules"

EXEC_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".msi", ".com", ".pif", ".jar", ".lnk"}
DOC_EXT = {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".txt",
           ".zip", ".rar", ".mp3", ".xls", ".xlsx"}
SUSPICIOUS_SEGS = {"temp", "tmp", "downloads", ".cache"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
SCAN_CAP = 60_000
MAX_DEPTH = 12
FULL_HASH_LIMIT = 256_000_000
MB_FEED = "https://bazaar.abuse.ch/export/csv/recent/"
HEX = set("0123456789abcdef")

SHIELD_PTS = [(90, 74), (132, 90), (132, 128), (90, 168), (48, 128), (48, 90)]

try:
    import pefile
except Exception:
    pefile = None

try:
    import yara
except Exception:
    yara = None

_compiled_rules = None
_rules_tried = False


# ------------------------------------------------------------------ storage
@contextlib.contextmanager
def db():
    BASE.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:
            con.execute("CREATE TABLE IF NOT EXISTS sigs(sha256 TEXT PRIMARY KEY, name TEXT)")
            con.execute("CREATE TABLE IF NOT EXISTS quar("
                        "id TEXT, orig TEXT, qpath TEXT, sha TEXT, reason TEXT,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            con.execute("CREATE TABLE IF NOT EXISTS ignored(path TEXT, size INTEGER,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            yield con
    finally:
        con.close()


def scalar(sql, default=0):
    try:
        with db() as con:
            r = con.execute(sql).fetchone()
            return r[0] if r else default
    except (sqlite3.Error, OSError):
        return default


def sig_count():
    return scalar("SELECT COUNT(*) FROM sigs")


def quar_count():
    return scalar("SELECT COUNT(*) FROM quar")


def load_ignores():
    try:
        with db() as con:
            return {(p, s) for p, s in con.execute("SELECT path, size FROM ignored")}
    except (sqlite3.Error, OSError):
        return set()


# --------------------------------------------------------------- detection
def sha256_of(path, limit=None):
    h = hashlib.sha256()
    read = 0
    try:
        with open(path, "rb") as f:
            while limit is None or read < limit:
                n = 1 << 20 if limit is None else min(1 << 20, limit - read)
                b = f.read(n)
                if not b:
                    break
                h.update(b)
                read += len(b)
    except OSError:
        return None
    return h.hexdigest()


def entropy(data):
    import math
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def get_rules():
    global _compiled_rules, _rules_tried
    if yara is None or _rules_tried:
        return _compiled_rules
    _rules_tried = True
    if not RULES.is_dir():
        return None
    files = {}
    for i, p in enumerate(sorted(RULES.glob("*.yar"))):
        files[f"r{i}"] = str(p)
    if not files:
        return None
    try:
        _compiled_rules = yara.compile(filepaths=files)
    except Exception:
        _compiled_rules = None
    return _compiled_rules


def inspect(path, size, sigs, heuristics=True):
    """Return (reason, score) or None. Score 1-3."""
    p = pathlib.Path(path)
    name = p.name.lower()
    segs = {s.lower() for s in p.parts}
    ext = p.suffix.lower()

    if ext not in EXEC_EXT:
        return None

    # full hash under the limit so values match published hashes
    if sigs and size <= FULL_HASH_LIMIT:
        h = sha256_of(path)
        if h and h in sigs:
            return f"signature: {sigs[h]}", 3

    rules = get_rules()
    if rules is not None:
        try:
            for m in rules.match(path, timeout=30):
                return f"yara: {m.rule}", 3
        except Exception:
            pass

    if not heuristics:
        return None

    # cheap structural checks before PE / size checks
    dots = name.split(".")
    if len(dots) > 2 and f".{dots[-1]}" in EXEC_EXT and f".{dots[-2]}" in DOC_EXT:
        return f"double extension (.{dots[-2]}.{dots[-1]})", 3
    if name.startswith(".") and ext in EXEC_EXT:
        return "hidden executable", 2
    if segs & SUSPICIOUS_SEGS and ext in (".exe", ".scr", ".js", ".vbs"):
        return "executable in a temp/download location", 1

    if size > FULL_HASH_LIMIT:
        return "large file, signature unverified", 1

    if pefile:
        pe = None
        try:
            pe = pefile.PE(path, fast_load=True)
            for s in pe.sections[:8]:
                if entropy(s.get_data(length=4096)) > 7.3:
                    return "packed/encrypted PE section", 2
        except Exception:
            pass
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass
    return None


def scan_targets(deep):
    home = pathlib.Path.home()
    if deep:
        roots = [home]
    else:
        roots = [home / n for n in ("Downloads", "Desktop", "Documents")]
        if os.name == "nt":
            t = os.environ.get("TEMP")
            if t:
                roots.append(pathlib.Path(t))
        else:
            roots.append(home / ".cache")
    return [r for r in roots if r.is_dir()]


def fetch_bazaar(limit=4000):
    """Pull recent SHA-256s from the public MalwareBazaar CSV feed."""
    headers = {"User-Agent": f"catav/{VERSION}"}
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if key:
        headers["Auth-Key"] = key
    req = urllib.request.Request(MB_FEED, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read().decode("utf-8-sig", "replace")
    body = [ln for ln in io.StringIO(raw) if ln.strip() and not ln.startswith("#")]
    rows, seen = [], set()
    try:
        for f in csv.reader(body, skipinitialspace=True):
            if len(f) < 9:
                continue
            sha = f[1].strip().strip('"').lower()
            if len(sha) != 64 or not all(c in HEX for c in sha) or sha in seen:
                continue
            sig = f[8].strip()
            if sig.lower() in ("", "n/a", "null"):
                sig = ""
            name = sig or f[5].strip() or "unknown"
            seen.add(sha)
            rows.append((sha, name))
            if len(rows) >= limit:
                break
    except csv.Error:
        pass
    return rows


# --------------------------------------------------------------------- app
class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.findings = []
        self.scanned = 0
        self.heuristics = True
        self.n_sigs = 0
        self.n_quar = 0
        self.results_win = None
        self.scan_failed = False
        self._pulling = False

        root.title(TITLE)
        root.configure(bg=BG)
        root.resizable(False, False)

        root.update_idletasks()
        x = max(0, (root.winfo_screenwidth() - W) // 2)
        y = max(0, (root.winfo_screenheight() - H) // 2)
        root.geometry(f"{W}x{H}+{x}+{y}")

        self.ui_s = self._sans(8)
        self.ui = self._sans(9)
        self.mono = self._mono(9)
        self.mono_s = self._mono(8)
        self.head = self._sans(15, "bold")
        self.big = self._sans(20, "bold")
        self.hero = self._sans(11, "bold")

        self.c = tk.Canvas(root, width=W, height=H, bg=BG, highlightthickness=0)
        self.c.place(x=0, y=0)
        self._chrome()
        self._tiles()
        self._bar()
        self.set_shield(100)
        self._recount()
        self._refresh()
        self.root.after(60, self._poll)

    def _sans(self, size, weight="normal"):
        if not hasattr(self, "_sans_fams"):
            self._sans_fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Segoe UI", "SF Pro Text", "Helvetica Neue",
                                "DejaVu Sans", "Liberation Sans", "Arial")
                    if f in self._sans_fams), "TkDefaultFont")
        return (fam, size, weight)

    def _mono(self, size, weight="normal"):
        if not hasattr(self, "_mono_fams"):
            self._mono_fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Consolas", "SF Mono", "DejaVu Sans Mono",
                                "Liberation Mono", "Courier New")
                    if f in self._mono_fams), "TkFixedFont")
        return (fam, size, weight)

    def _top(self, title, w=520, h=300):
        t = tk.Toplevel(self.root)
        t.title(title)
        t.configure(bg=BG)
        t.resizable(False, False)
        self.root.update_idletasks()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        x = max(0, rx + (W - w) // 2)
        y = max(0, ry + (H - h) // 2)
        t.geometry(f"{w}x{h}+{x}+{y}")
        return t

    def _btn(self, parent, text, cmd, primary=False):
        b = tk.Button(parent, text=text, command=cmd, bg=BTN_BG, fg=BLUE,
                      activebackground=BTN_HOV, activeforeground=BLUE_HI,
                      relief="flat", bd=0, highlightthickness=1,
                      highlightbackground=BLUE if primary else LINE,
                      highlightcolor=BLUE, padx=10, pady=4,
                      font=self.ui, cursor="hand2")
        b.bind("<Enter>", lambda e: b.configure(bg=BTN_HOV, fg=BLUE_HI))
        b.bind("<Leave>", lambda e: b.configure(bg=BTN_BG, fg=BLUE))
        return b

    # ---------------------------------------------------------------- chrome
    def _chrome(self):
        c = self.c
        # header strip
        c.create_rectangle(0, 0, W, 58, fill=HDR, outline="")
        c.create_rectangle(0, 0, 4, 58, fill=BLUE, outline="")
        c.create_text(18, 14, anchor="nw", text=TITLE.upper(), fill=TEXT, font=self.head)
        c.create_text(18, 38, anchor="nw",
                      text="HEURISTIC + HASH · NOT A REPLACEMENT FOR DEFENDER",
                      fill=DIM, font=self.ui_s)
        c.create_line(0, 58, W, 58, fill=LINE)

        # status pill (top-right), driven by _pill()
        self.pill_box = c.create_rectangle(452, 18, 582, 40, fill=BTN_BG,
                                           outline=GREEN, width=1)
        self.pill_dot = c.create_oval(462, 25, 470, 33, fill=GREEN, outline="")
        self.pill_t = c.create_text(478, 29, anchor="w", text="NO THREATS",
                                    fill=GREEN, font=self.ui_s)

        # shield card
        self._card(24, 64, 156, 174)

        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=LINE, fill="", width=6)
        self.fill = c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                                     fill=BLUE, outline="")
        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=BLUE, fill="", width=6)
        self.score_t = c.create_text(90, 116, text="100", fill=BG, font=self.big)
        c.create_text(90, 138, text="SHIELD", fill=DIM, font=self.ui_s)

        self.v_scanned = self._stat(164, 64, "SCANNED", "0")
        self.v_sigs = self._stat(164, 122, "SIGNATURES", "0")
        self.v_threats = self._stat(376, 64, "THREATS", "0")
        self.v_quar = self._stat(376, 122, "QUARANTINE", "0")

    def _card(self, x0, y0, x1, y1, accent=None):
        self.c.create_rectangle(x0, y0, x1, y1, fill=SURF, outline=LINE)
        if accent:
            self.c.create_rectangle(x0, y0, x0 + 3, y1, fill=accent, outline="")

    def _stat(self, x, y, label, value):
        self._card(x, y, x + 206, y + 52, accent=BLUE)
        self.c.create_text(x + 14, y + 8, anchor="nw", text=label, fill=DIM, font=self.ui_s)
        return self.c.create_text(x + 14, y + 20, anchor="nw", text=value,
                                  fill=TEXT, font=self.big)

    def _pill(self):
        if self.busy:
            col, txt = BLUE, "SCANNING"
        elif self.findings:
            col, txt = RED, f"AT RISK · {len(self.findings)}"
        else:
            col, txt = GREEN, "NO THREATS"
        self.c.itemconfigure(self.pill_box, outline=col)
        self.c.itemconfigure(self.pill_dot, fill=col)
        self.c.itemconfigure(self.pill_t, text=txt, fill=col)

    def _tiles(self):
        mods = [("DEEP SCAN", lambda: self.scan(True)),
                ("QUARANTINE", self.win_quar),
                ("SIGNATURES", self.win_sigs),
                ("LOG", self.win_log),
                ("HEURISTICS: ON", self.toggle_heur),
                ("RESTORE ALL", self.restore_all)]
        for i, (label, cmd) in enumerate(mods):
            x, y = 24 + (i % 3) * 188, 182 + (i // 3) * 48
            b = tk.Button(self.root, text=label, command=cmd, bg=BTN_BG, fg=BLUE,
                          activebackground=BTN_HOV, activeforeground=BLUE_HI,
                          relief="flat", bd=0, highlightthickness=1,
                          highlightbackground=LINE, highlightcolor=BLUE,
                          font=self.ui, cursor="hand2")
            b.bind("<Enter>", lambda e, w=b: w.configure(bg=BTN_HOV, fg=BLUE_HI))
            b.bind("<Leave>", lambda e, w=b: w.configure(bg=BTN_BG, fg=BLUE))
            b.place(x=x, y=y, width=182, height=40)
            if i == 4:
                self.bt_heur = b

    def _bar(self):
        self.btn = tk.Button(self.root, text="SCAN",
                             command=lambda: self.scan(False),
                             bg=BTN_BG, fg=BLUE,
                             activebackground=BTN_HOV, activeforeground=BLUE_HI,
                             relief="flat", bd=0, highlightthickness=1,
                             highlightbackground=BLUE, highlightcolor=BLUE_HI,
                             font=self.hero, cursor="hand2")
        self.btn.bind("<Enter>", lambda e: self.btn.configure(bg=BTN_HOV))
        self.btn.bind("<Leave>", lambda e: self.btn.configure(bg=BTN_BG))
        self.btn.place(x=BAR_X, y=284, width=BAR_W, height=44)
        self.c.create_rectangle(BAR_X, 338, BAR_X + BAR_W, 341, fill=LINE, outline="")
        self.prog = self.c.create_rectangle(BAR_X, 338, BAR_X, 341, fill=BLUE, outline="")
        self.status = self.c.create_text(BAR_X, 348, anchor="nw",
                                         text="ready · quick scan: profile dirs",
                                         fill=DIM, font=self.ui_s)
        self.c.create_text(BAR_X, 374, anchor="nw",
                           text="QUARANTINE: ~/.catav/quarantine · ON-DEMAND ONLY",
                           fill=FAINT, font=self.ui_s)

    def say(self, m):
        self.c.itemconfigure(self.status, text=m)

    def _recount(self):
        self.n_sigs = sig_count()
        self.n_quar = quar_count()

    def _refresh(self):
        self.c.itemconfigure(self.v_sigs, text=str(self.n_sigs))
        self.c.itemconfigure(self.v_quar, text=str(self.n_quar))
        self.c.itemconfigure(self.v_threats, text=str(len(self.findings)),
                             fill=RED if self.findings else TEXT)
        self.c.itemconfigure(self.v_scanned, text=str(self.scanned))
        self._pill()

    def set_shield(self, s):
        s = max(0, min(100, s))
        t = s / 100.0
        bottom = 168
        pts = [(x, bottom - (bottom - y) * t) for x, y in SHIELD_PTS]
        self.c.coords(self.fill, *[v for pt in pts for v in pt])
        self.c.itemconfigure(self.score_t, text=str(s),
                             fill=BG if s > 55 else TEXT)

    def toggle_heur(self):
        self.heuristics = not self.heuristics
        self.bt_heur.configure(text=f"HEURISTICS: {'ON' if self.heuristics else 'OFF'}")
        self.say(f"heuristics {'enabled' if self.heuristics else 'disabled'}")

    # ------------------------------------------------------------------ scan
    def scan(self, deep):
        if self.busy:
            return
        self.busy = True
        self.scan_failed = False
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        self.findings, self.scanned = [], 0
        self.btn.configure(state="disabled", text="SCANNING…",
                           bg=BTN_BG, fg=FAINT, disabledforeground=FAINT)
        self.set_shield(100)
        self.c.coords(self.prog, BAR_X, 338, BAR_X, 341)
        self.say("loading signatures…")
        threading.Thread(target=self._work, args=(deep,), daemon=True).start()

    def _work(self, deep):
        n = 0
        heur = self.heuristics  # snapshot
        try:
            try:
                with db() as con:
                    sigs = dict(con.execute("SELECT sha256, name FROM sigs"))
            except (sqlite3.Error, OSError):
                sigs = {}
            ignored = load_ignores()
            own = os.path.normcase(os.path.abspath(BASE))
            roots = scan_targets(deep)
            if not roots:
                self.q.put(("say", "no scan roots found"))
                return
            self.q.put(("say", f"scanning {len(roots)} root(s)…"))
            capped = False
            for r in roots:
                if capped:
                    break
                for dp, dn, fn in os.walk(r):
                    if capped:
                        break
                    rel = os.path.relpath(dp, r)
                    depth = 0 if rel == "." else rel.count(os.sep) + 1
                    if depth >= MAX_DEPTH:
                        dn[:] = []
                        continue
                    dn[:] = [d for d in dn
                             if d not in SKIP_DIRS
                             and os.path.normcase(os.path.abspath(os.path.join(dp, d))) != own][:60]
                    for f in fn:
                        fp = os.path.join(dp, f)
                        try:
                            size = os.path.getsize(fp)
                        except OSError:
                            continue
                        if size > 2_000_000_000 or (fp, size) in ignored:
                            continue
                        n += 1
                        try:
                            hit = inspect(fp, size, sigs, heur)
                        except Exception:
                            hit = None
                        if hit:
                            self.q.put(("hit", fp, hit[0], hit[1], size))
                        if n % 25 == 0:
                            self.q.put(("prog", n))
                        if n >= SCAN_CAP:
                            capped = True
                            break
        except Exception as exc:
            self.q.put(("fail", f"scan aborted: {exc}"))
        finally:
            self.q.put(("done", n))

    # ------------------------------------------------------------------ poll
    def _poll(self):
        try:
            while True:
                try:
                    msg = self.q.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._dispatch(msg)
                except Exception:
                    pass
        except Exception:
            pass
        try:
            self._refresh()
        except tk.TclError:
            return
        try:
            self.root.after(80, self._poll)
        except tk.TclError:
            pass

    def _dispatch(self, msg):
        k = msg[0]
        if k == "hit":
            self.findings.append(msg[1:])
            self.say(f"threat: {msg[2]}")
        elif k == "prog":
            self.scanned = msg[1]
            self.c.coords(self.prog, BAR_X, 338,
                          BAR_X + min(BAR_W, msg[1] * BAR_W // SCAN_CAP), 341)
        elif k == "say":
            self.say(msg[1])
        elif k == "fail":
            self.scan_failed = True
            self.say(msg[1])
        elif k == "recount":
            self._recount()
        elif k == "done":
            self._done(msg[1])

    def _done(self, n):
        self.busy = False
        self.scanned = n
        self.btn.configure(state="normal", text="SCAN",
                           bg=BTN_BG, fg=BLUE, disabledforeground=FAINT)
        self.c.coords(self.prog, BAR_X, 338, BAR_X, 341)
        self.set_shield(max(0, 100 - len(self.findings) * 12))
        if not self.scan_failed:
            self.say(f"{n} files · {len(self.findings)} finding(s)")
        self._refresh()
        if self.scan_failed:
            messagebox.showwarning(TITLE, "Scan did not finish.\n\nSee the status line.")
        elif self.findings:
            self.win_results()
        else:
            messagebox.showinfo(TITLE, "Nothing found.\n\nHeuristics only — "
                                       "this is not a clean bill of health.")

    # --------------------------------------------------------------- results
    def win_results(self):
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        t = self.results_win = self._top("Findings")

        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=LINE,
                        selectforeground=BLUE_HI, relief="flat", font=self.mono,
                        activestyle="none", highlightthickness=0, bd=0)
        lb.pack(fill="both", expand=True, padx=10, pady=10)

        def refill():
            lb.delete(0, "end")
            for path, reason, score, _ in self.findings:
                lb.insert("end", f"[{score}] {reason}  ·  {path}")

        refill()

        def quar():
            indices = sorted(lb.curselection(), reverse=True)
            if not indices:
                return
            for i in indices:
                path, reason, _, _ = self.findings[i]
                if self.quarantine(path, reason):
                    del self.findings[i]
            refill()
            self._rescore()

        def ignore():
            indices = sorted(lb.curselection(), reverse=True)
            if not indices:
                return
            try:
                with db() as con:
                    for i in indices:
                        path, _, _, size = self.findings[i]
                        con.execute("INSERT INTO ignored(path,size) VALUES(?,?)",
                                    (path, size))
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            for i in indices:
                del self.findings[i]
            refill()
            self._rescore()
            self.say(f"ignored {len(indices)} path(s)")

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=10, pady=(0, 10))
        self._btn(row, "QUARANTINE SELECTED", quar, primary=True).pack(side="left", padx=(0, 6))
        self._btn(row, "IGNORE SELECTED", ignore).pack(side="left")

    def _rescore(self):
        self.set_shield(max(0, 100 - len(self.findings) * 12))
        self._refresh()

    def quarantine(self, path, reason):
        try:
            sha = sha256_of(path) or ""
            qid = uuid.uuid4().hex
            qp = QUAR / f"{qid}.quar"
            with db() as con:
                con.execute("INSERT INTO quar(id,orig,qpath,sha,reason) VALUES(?,?,?,?,?)",
                            (qid, path, str(qp), sha, reason))
            try:
                shutil.move(path, qp)
            except OSError:
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise
            self._recount()
            self.say(f"quarantined → {qid[:8]}")
            return True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not quarantine:\n{exc}")
            return False

    # ------------------------------------------------------------- windows
    def win_quar(self):
        t = self._top("Quarantine")
        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=LINE, relief="flat",
                        font=self.mono, activestyle="none", highlightthickness=0, bd=0)
        lb.pack(fill="both", expand=True, padx=10, pady=10)
        rows = []
        try:
            with db() as con:
                rows = con.execute(
                    "SELECT id,orig,reason FROM quar ORDER BY ts DESC").fetchall()
        except sqlite3.Error:
            pass
        for qid, orig, reason in rows:
            lb.insert("end", f"{qid[:8]}  {reason}  ·  {orig}")

        def restore():
            indices = sorted(lb.curselection(), reverse=True)
            for i in indices:
                qid, orig, _ = rows[i]
                if self._restore(qid, orig):
                    lb.delete(i)
                    rows.pop(i)

        def purge():
            sel = lb.curselection()
            if not sel:
                return
            if not messagebox.askyesno("Delete", f"Permanently delete {len(sel)} file(s)?"):
                return
            for i in sorted(sel, reverse=True):
                if self._purge(rows[i][0]):
                    lb.delete(i)
                    rows.pop(i)

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=10, pady=(0, 10))
        self._btn(row, "RESTORE SELECTED", restore).pack(side="left", padx=(0, 6))
        self._btn(row, "DELETE PERMANENTLY", purge).pack(side="left")

    def _restore(self, qid, orig, quiet=False):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if not r:
                return True
            if not os.path.exists(r[0]):
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise OSError(f"quarantined copy is missing; record removed\n{r[0]}")
            dest = pathlib.Path(orig)
            dest.parent.mkdir(parents=True, exist_ok=True)
            base, k = dest, 0
            while dest.exists():
                k += 1
                tag = "restored" if k == 1 else f"restored{k}"
                dest = base.with_name(f"{base.stem}.{tag}{base.suffix}")
            shutil.move(r[0], dest)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say(f"restored → {dest.name}")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            if not quiet:
                messagebox.showerror(TITLE, f"Could not restore:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def _purge(self, qid):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if r:
                pathlib.Path(r[0]).unlink(missing_ok=True)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say("deleted permanently")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not delete:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def restore_all(self):
        if not messagebox.askyesno("Restore all", "Put every quarantined file back?"):
            return
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig FROM quar").fetchall()
        except (sqlite3.Error, OSError):
            return
        done = sum(1 for qid, orig in rows if self._restore(qid, orig, quiet=True))
        self.say(f"restored {done} file(s)")
        if done < len(rows):
            messagebox.showerror(TITLE,
                                 f"{len(rows) - done} file(s) could not be restored.")

    def win_sigs(self):
        t = self._top("Signatures")
        tk.Label(t, text="One per line:  <sha256> <name>", bg=BG, fg=DIM,
                 font=self.ui_s).pack(anchor="w", padx=10, pady=(10, 4))
        box = tk.Text(t, height=10, bg=SURF, fg=TEXT, insertbackground=TEXT,
                      relief="flat", font=self.mono, highlightthickness=0, bd=0)
        box.pack(fill="both", expand=True, padx=10)

        def add():
            n = 0
            try:
                with db() as con:
                    before = con.total_changes
                    for line in box.get("1.0", "end").splitlines():
                        parts = line.split(None, 1)
                        if len(parts) != 2:
                            continue
                        sha = parts[0].lower()
                        if len(sha) == 64 and all(c in HEX for c in sha):
                            con.execute("INSERT OR IGNORE INTO sigs VALUES(?,?)",
                                        (sha, parts[1].strip()))
                    n = con.total_changes - before
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            box.delete("1.0", "end")
            self.say(f"added {n} signature(s)")
            self._recount()
            self._refresh()

        def pull():
            if self._pulling:
                return
            self._pulling = True
            self.say("pulling MalwareBazaar feed…")

            def work():
                try:
                    rows = fetch_bazaar()
                    if not rows:
                        self.q.put(("say", "feed returned no usable rows"))
                        return
                    with db() as con:
                        before = con.total_changes
                        con.executemany("INSERT OR IGNORE INTO sigs VALUES(?,?)", rows)
                        new = con.total_changes - before
                    self.q.put(("say", f"pulled {len(rows)} signatures ({new} new)"))
                    self.q.put(("recount",))
                except Exception as exc:
                    self.q.put(("say", f"feed failed: {exc}"))
                finally:
                    self._pulling = False

            threading.Thread(target=work, daemon=True).start()

        row = tk.Frame(t, bg=BG)
        row.pack(pady=10)
        self._btn(row, "ADD", add).pack(side="left", padx=(0, 6))
        self._btn(row, "PULL FROM MALWAREBAZAAR", pull, primary=True).pack(side="left")

    def win_log(self):
        t = self._top("Log")
        box = tk.Text(t, bg=SURF, fg=TEXT, relief="flat", font=self.mono,
                      wrap="none", highlightthickness=0, bd=0)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        try:
            with db() as con:
                rows = con.execute(
                    "SELECT ts,reason,orig FROM quar ORDER BY ts DESC").fetchall()
            box.insert("end", "\n".join(f"{ts}  {r}  {o}" for ts, r, o in rows) or "Empty.")
        except (sqlite3.Error, OSError) as exc:
            box.insert("end", f"Log error: {exc}")


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()