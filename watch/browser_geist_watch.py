#!/usr/bin/env python3
"""
BrowserGeist Watch (Linux): the resident tripwire half of BrowserGeist.

Mirrors the Windows watcher's two tiers:

  Fast tier (every 2 seconds): count hijack marker strings in Chrome's
  sync store (Sync Data/LevelDB). A rise means something re-wrote a bad
  search engine into the account sync data, which is how the search-boss
  hijack kept coming back after local fixes. A rise triggers a full
  sweep immediately.

  Full sweep (every 30 seconds, on a fast-tier rise, and whenever a key
  profile file changes): Web Data bad engine rows and default provider
  id, new native messaging host manifests, new autostart entries, user
  systemd units and crontab changes, new processes running from
  user-writable paths, and new extension folders.

The watcher only watches and logs. It never edits anything; repair is
the guard's job (browser_geist.py repair).

Paths come from the same environment overrides as the guard:
BG_USER_DATA, BG_PROFILE, BG_STATE. Markers default to the search-boss
family and can be extended with BG_WATCH_MARKERS (comma separated).
State (baseline.json, watch.log) lives in BG_STATE.

Usage:
  browser_geist_watch.py            run the watch loop
  browser_geist_watch.py --once     baseline if none saved, else one
                                    comparison sweep against it
"""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

USER_DATA = os.environ.get(
    "BG_USER_DATA",
    os.path.expanduser("~/.config/google-chrome"))
PROFILE = os.environ.get("BG_PROFILE", os.path.join(USER_DATA, "Default"))
STATE_DIR = os.environ.get(
    "BG_STATE", os.path.expanduser("~/.browsergeist"))
LOG = os.path.join(STATE_DIR, "watch.log")
BASELINE_FILE = os.path.join(STATE_DIR, "watch-baseline.json")
MARKERS = [m for m in os.environ.get(
    "BG_WATCH_MARKERS", "search-boss,kvsrchrdr").split(",") if m]

NMH_DIRS = [
    "~/.config/google-chrome/NativeMessagingHosts",
    "~/.config/google-chrome-beta/NativeMessagingHosts",
    "~/.config/chromium/NativeMessagingHosts",
    "~/.mozilla/native-messaging-hosts",
    "/etc/opt/chrome/native-messaging-hosts",
    "/etc/chromium/native-messaging-hosts",
    "/usr/lib/mozilla/native-messaging-hosts",
    "/usr/lib64/mozilla/native-messaging-hosts",
]
AUTOSTART_DIRS = ["~/.config/autostart", "~/.config/systemd/user"]
PROFILE_FILES = ("Web Data", "Web Data-wal", "Secure Preferences",
                 "Preferences")
WRITABLE_ROOTS = (os.path.expanduser("~"), "/tmp", "/var/tmp", "/dev/shm")


def log(msg):
    line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def sync_bad_count():
    n = 0
    leveldb = os.path.join(PROFILE, "Sync Data", "LevelDB")
    if not os.path.isdir(leveldb):
        return 0
    for name in os.listdir(leveldb):
        p = os.path.join(leveldb, name)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, "rb") as f:
                data = f.read()
            text = data.decode("ascii", "ignore")
            for m in MARKERS:
                n += text.count(m)
        except OSError:
            continue
    return n


def webdata_status():
    """(default_id, bad_rows, total_rows) from a WAL-merged copy."""
    src = os.path.join(PROFILE, "Web Data")
    tmp = os.path.join(STATE_DIR, "webdata-copy.db")
    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        shutil.copy(src, tmp)
        for ext in ("-wal", "-shm"):
            if os.path.exists(src + ext):
                shutil.copy(src + ext, tmp + ext)
        con = sqlite3.connect(tmp)
        cur = con.cursor()
        meta = dict(cur.execute("select key, value from meta").fetchall())
        rows = cur.execute(
            "select short_name, keyword, url from keywords").fetchall()
        con.close()
    except Exception as e:
        return None, ["error: %s" % e], 0
    try:
        import browser_geist as _guard
        bad = [r for r in rows
               if _guard.bad_engine_row((0,) + tuple(r) + ("",))]
    except Exception:
        # Fallback without the guard module: marker strings only. A
        # naive brand test false-positives on Chrome's own template
        # URLs, so it is deliberately not approximated here.
        bad = [r for r in rows if any(m in str(r) for m in MARKERS)]
    return meta.get("Default Search Provider ID"), bad, len(rows)


def nmh_snapshot():
    out = {}
    for d in NMH_DIRS:
        d = os.path.expanduser(d)
        if os.path.isdir(d):
            for name in os.listdir(d):
                out[os.path.join(d, name)] = 1
    return out


def autostart_snapshot():
    out = {}
    for d in AUTOSTART_DIRS:
        d = os.path.expanduser(d)
        if os.path.isdir(d):
            for name in os.listdir(d):
                p = os.path.join(d, name)
                try:
                    with open(p, "rb") as f:
                        out[p] = hashlib.md5(f.read()).hexdigest()
                except OSError:
                    out[p] = "unreadable"
    try:
        cron = subprocess.run(["crontab", "-l"], capture_output=True,
                              text=True, timeout=5).stdout
        out["<crontab>"] = hashlib.md5(cron.encode()).hexdigest()
    except Exception:
        pass
    return out


def proc_snapshot():
    out = {}
    try:
        ps = subprocess.run(["ps", "-eo", "pid=,ppid=,args="],
                            capture_output=True, text=True,
                            timeout=10).stdout
    except Exception:
        return out
    for line in ps.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid, ppid, args = parts
        exe = args.split()[0]
        if exe.startswith(WRITABLE_ROOTS) and os.path.sep in exe:
            out[exe] = "pid=%s parent=%s cmd=%s" % (pid, ppid, args[:160])
    return out


def ext_snapshot():
    out = {}
    d = os.path.join(PROFILE, "Extensions")
    if os.path.isdir(d):
        for name in os.listdir(d):
            out[os.path.join(d, name)] = 1
    return out


def profile_hashes():
    out = {}
    for name in PROFILE_FILES:
        p = os.path.join(PROFILE, name)
        if os.path.exists(p):
            try:
                with open(p, "rb") as f:
                    out[name] = hashlib.md5(f.read()).hexdigest()
            except OSError:
                out[name] = "locked"
    return out


def take_baseline():
    default_id, _bad, _total = webdata_status()
    return {
        "sync": sync_bad_count(),
        "default_id": default_id,
        "nmh": nmh_snapshot(),
        "autostart": autostart_snapshot(),
        "proc": proc_snapshot(),
        "ext": ext_snapshot(),
        "hashes": profile_hashes(),
    }


def full_sweep(state, reason):
    default_id, bad, _total = webdata_status()
    if bad and bad != ["error"] and not str(bad[0]).startswith("error"):
        log("ALERT [%s]: Web Data contains a bad search engine row: %s"
            % (reason, bad))
    if default_id is not None and state.get("default_id") is not None \
            and str(default_id) != str(state["default_id"]):
        log("ALERT [%s]: default search provider id changed %s -> %s"
            % (reason, state["default_id"], default_id))
        state["default_id"] = default_id
    for label, snap, key in (("native messaging host", nmh_snapshot(), "nmh"),
                             ("autostart entry", autostart_snapshot(), "autostart"),
                             ("process from user-writable path", proc_snapshot(), "proc"),
                             ("extension folder", ext_snapshot(), "ext")):
        for k in snap:
            if k not in state[key]:
                log("ALERT [%s]: new %s: %s" % (reason, label, k))
                state[key][k] = snap[k]
            elif key == "autostart" and snap[k] != state[key][k]:
                log("ALERT [%s]: autostart entry changed: %s" % (reason, k))
                state[key][k] = snap[k]


def run_loop():
    log("=== BrowserGeist Watch started (fast tier 2s, full sweep 30s) ===")
    state = take_baseline()
    log("Baseline: syncBad=%d nmh=%d autostart=%d userPathProcs=%d "
        "extFolders=%d" % (state["sync"], len(state["nmh"]),
                           len(state["autostart"]), len(state["proc"]),
                           len(state["ext"])))
    last_full = time.time()
    while True:
        time.sleep(2)
        s = sync_bad_count()
        if s > state["sync"]:
            log("ALERT [fast]: sync store bad-string count rose %d -> %d "
                "(something re-wrote a hijack marker into Chrome sync data)"
                % (state["sync"], s))
            state["sync"] = s
            full_sweep(state, "fast-trigger")
            last_full = time.time()
        elif s < state["sync"]:
            state["sync"] = s
        h = profile_hashes()
        if h != state["hashes"]:
            state["hashes"] = h
            full_sweep(state, "profile-file-change")
            last_full = time.time()
        elif time.time() - last_full >= 30:
            full_sweep(state, "scheduled")
            last_full = time.time()


def run_once():
    if not os.path.exists(BASELINE_FILE):
        state = take_baseline()
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f)
        log("Baseline saved: syncBad=%d nmh=%d autostart=%d "
            "userPathProcs=%d extFolders=%d"
            % (state["sync"], len(state["nmh"]), len(state["autostart"]),
               len(state["proc"]), len(state["ext"])))
        return 0
    with open(BASELINE_FILE, encoding="utf-8") as f:
        state = json.load(f)
    s = sync_bad_count()
    if s != state["sync"]:
        log("ALERT [once]: sync store bad-string count %d -> %d"
            % (state["sync"], s))
        state["sync"] = s
    full_sweep(state, "once")
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)
    log("One-shot sweep complete.")
    return 0


if __name__ == "__main__":
    if "--once" in sys.argv:
        sys.exit(run_once())
    run_loop()
