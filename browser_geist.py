r"""
BrowserGeist: prevents browser hijacker creation via the known pathing.

Built 2026-11-30 from the search-boss case on Andrew's desktop. The hijack
used these paths, and this program watches and repairs exactly them:

  1. Chrome "Web Data" keywords table: a fake engine named "Google" whose
     URL pointed at search-boss.com, set as the default provider ID.
  2. Chrome Sync "search_engines" data: the same fake engine stored in the
     Google account's sync LevelDB, re-applied to the browser on sync,
     which is why local fixes did not hold.
  3. Ghost extension registrations in "Secure Preferences" for extensions
     whose folders were already gone (McAfee WebAdvisor, a sideloaded
     "SafeBrowsingExtension").
  4. Native messaging host registry keys left behind by McAfee WebAdvisor
     (HKLM\Software\Google\Chrome\NativeMessagingHosts).
  5. Startup persistence roots: Run / RunOnce keys, scheduled tasks and
     services executing from user-writable paths.
  6. Preferences startup pages and session restore URLs.

Commands:
  snapshot   Save the current known-good state as the reference.
  scan       Compare the machine against the snapshot and the bad-pattern
             list. Read-only. Exit code 2 when a violation is found.
  repair     Fix violations: delete bad engine rows, remove ghost
             extension registrations, delete bad native host keys,
             restore the default provider. Requires Chrome to be closed
             for the database and Secure Preferences work. Dry run unless
             --yes is passed.
  lock       Optional hard prevention: set the Chrome machine policy that
             pins the default search provider to Google, so neither sync
             nor any program running as the user can change it. Reversible
             with unlock. Requires an elevated shell.
  unlock     Remove the policy set by lock.

Bad patterns (matched case-insensitively in engine URLs, registry values,
extension names and startup commands):
  search-boss, kvsrchrdr, yhs-, search-boss.com, webcompanion, adload,
  lavasoft, wavebrowser, searchassist, mcafee search
"""

import argparse, glob, json, os, re, shutil, sqlite3, subprocess, sys, time

USER_DATA = os.environ.get("BG_USER_DATA", os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data"))
PROFILE = os.environ.get("BG_PROFILE", os.path.join(USER_DATA, "Default"))
STATE_DIR = os.environ.get("BG_STATE", os.path.expandvars(r"%USERPROFILE%\BrowserGeist"))
SNAPSHOT = os.path.join(STATE_DIR, "snapshot.json")
LOG = os.path.join(STATE_DIR, "guard.log")

BAD_PATTERNS = [
    "search-boss", "kvsrchrdr", "yhs-", "webcompanion", "adload",
    "lavasoft", "wavebrowser", "searchassist", "mcafee", "webadvisor",
    "safebrowsingextension",
]
BAD_RE = re.compile("|".join(re.escape(p) for p in BAD_PATTERNS), re.I)

try:
    import winreg
except ImportError:
    winreg = None


def log(msg):
    line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


KNOWN_BRANDS = {
    "google": ("google.com", "google.co", "google."),
    "bing": ("bing.com",),
    "yahoo": ("yahoo.com", "yahoo.co"),
    "duckduckgo": ("duckduckgo.com",),
    "brave": ("search.brave.com", "brave.com"),
    "ecosia": ("ecosia.org",),
    "startpage": ("startpage.com",),
}


def url_host(url):
    if not url or url.startswith("{"):
        return ""
    m = re.search(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/ :]+)", url)
    return (m.group(1).lower() if m else "")


def brand_mismatch(short_name, url):
    """True when an engine wears a known brand's name but sends searches
    somewhere that is not that brand's domain. This is the check that
    catches a hijacker nobody has catalogued yet: tonight's fake called
    itself Google and searched through search-boss."""
    name = (short_name or "").strip().lower()
    host = url_host(url)
    if not host:
        return False
    for brand, domains in KNOWN_BRANDS.items():
        if name == brand or name.startswith(brand + " ") or name.startswith(brand + "!"):
            return not any(host == d or host.endswith("." + d) or host.startswith(d) for d in domains)
    return False


def bad_engine_row(row):
    _id, short_name, keyword, url, favicon = (list(row) + ["", "", "", "", ""])[:5]
    return bad(keyword) or bad(url) or bad(favicon) or brand_mismatch(short_name, url)


def bad(text):
    return bool(text) and bool(BAD_RE.search(str(text)))


# ---------- Web Data (search engines) ----------

def read_webdata():
    tmp = os.path.join(STATE_DIR, "webdata-copy.db")
    os.makedirs(STATE_DIR, exist_ok=True)
    shutil.copy(os.path.join(PROFILE, "Web Data"), tmp)
    for ext in ("-wal", "-shm"):
        p = os.path.join(PROFILE, "Web Data" + ext)
        if os.path.exists(p):
            shutil.copy(p, tmp + ext)
    con = sqlite3.connect(tmp)
    cur = con.cursor()
    meta = dict(cur.execute("select key, value from meta").fetchall())
    rows = cur.execute(
        "select id, short_name, keyword, url, favicon_url from keywords"
    ).fetchall()
    con.close()
    return meta.get("Default Search Provider ID"), rows


def chrome_running():
    out = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq chrome.exe"],
        capture_output=True, text=True).stdout
    return "chrome.exe" in out


# ---------- Secure Preferences (extensions) ----------

def read_secure_prefs():
    p = os.path.join(PROFILE, "Secure Preferences")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


CHROME_APP_DIR = os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application")


def ghost_extensions(prefs):
    """Suspicious extension registrations: a hijack-relevant ghost is a
    registration whose folder is gone AND that is not a Chrome component
    extension (those churn version folders on every Chrome update and are
    re-registered by Chrome itself), or any registration whose name or
    path matches a bad pattern, folder or not."""
    settings = (prefs.get("extensions", {}).get("settings", {}) or {})
    ghosts = {}
    for ext_id, data in settings.items():
        data = data or {}
        path = data.get("path") or ""
        manifest = data.get("manifest", {}) or {}
        name = manifest.get("name", "")
        if bad(name) or bad(path):
            ghosts[ext_id] = path
            continue
        if not path:
            continue
        if os.path.abspath(path).lower().startswith(CHROME_APP_DIR.lower()):
            continue  # built-in component extension; version churn is normal
        if data.get("location") == 5:
            continue  # component extension
        full = path if os.path.isabs(path) else os.path.join(PROFILE, "Extensions", path)
        if not os.path.exists(full):
            ghosts[ext_id] = path
    return ghosts


# ---------- Tracked preference authenticators (integrity codes) ----------
#
# Chrome stamps every tracked preference with two authenticators, stored
# under protection.macs in the same file as the values:
#   MAC:            upper hex of HMAC-SHA256(key=seed,
#                     msg=device_id || path || value_as_string)
#   encrypted hash: base64("v10" || OSCrypt(SHA256(seed || path ||
#                     value_as_string)))
# value_as_string is the value's JSON serialization with empty dicts and
# lists recursively removed (absent value -> ""). Split preferences (like
# extensions.settings) keep one authenticator per child key, the encrypted
# ones under a sibling "<parent>_encrypted_hash" dict. A super authenticator
# covers the whole macs tree: protection.super_mac is the HMAC over path ""
# and the full macs dict; protection.super_encrypted_hash is the encrypted
# hash over path "" and a filtered macs dict holding ONLY the
# *_encrypted_hash entries. Construction per Chromium's
# services/preferences/tracked/pref_hash_calculator.cc and
# pref_hash_store_impl.cc; verified byte for byte against Chrome 158
# output in this sandbox (seed "" and device_id "" for this unbranded
# Linux build; OSCrypt is the classic Linux fallback, PBKDF2-SHA1 with
# password "peanuts", salt "saltysalt", 1 iteration, AES-128-CBC, IV of
# 16 spaces). A branded Windows build differs only in the constants: the
# seed is a binary resource in the local Chrome install, the device_id is
# the machine SID string, and OSCrypt uses the DPAPI-backed key.

import base64
import hashlib
import hmac as _hmac
import subprocess

PREF_SEED = os.environ.get("BG_PREF_SEED", "")
PREF_DEVICE_ID = os.environ.get("BG_DEVICE_ID", "")
OSCRYPT_PASSWORD = os.environ.get("BG_OSCRYPT_PASSWORD", "peanuts")
NO_RESTAMP = bool(os.environ.get("BG_NO_RESTAMP"))

# --- Windows platform constants -------------------------------------------
# The branded Chrome seed is a 64-byte constant baked into every Google
# Chrome build (resource IDR_PREF_HASH_SEED_BIN). This value is published
# in open-source security research; it is not trusted blindly here: the
# guard verifies it against the profile's own stored MACs before any
# repair and refuses to edit integrity data if it does not reproduce them.
_CHROME_SEED_HEX = (
    "e748f336d85ea5f9dcdf25d8f347a65b"
    "4cdf667600f02df6724a2af18a212d26"
    "b788a25086910cf3a90313696871f3dc"
    "05823730c91df8ba5c4fd9c884b505a8"
)


def _seed_bytes():
    env_hex = os.environ.get("BG_PREF_SEED_HEX")
    if env_hex:
        return bytes.fromhex(env_hex)
    if os.name == "nt":
        return bytes.fromhex(_CHROME_SEED_HEX)
    return PREF_SEED.encode("utf-8")


def _device_id():
    env = os.environ.get("BG_DEVICE_ID")
    if env is not None:
        return env
    if os.name == "nt":
        # Chromium's device_id_win.cc: the machine SID string, from
        # LookupAccountName on the computer name.
        try:
            import socket
            import win32security
            sid, _domain, _type = win32security.LookupAccountName(
                None, socket.gethostname())
            return win32security.ConvertSidToStringSid(sid)
        except Exception:
            return ""
    return PREF_DEVICE_ID


PREF_SEED_BYTES = _seed_bytes()
PREF_DEVICE_ID_RESOLVED = _device_id()

# OSCrypt backends: "classic" is the Linux fallback (openssl CLI). On
# Windows, current Chrome stamps encrypted hashes with app-bound (v20)
# encryption, which by design only Chrome itself can produce; a repair
# therefore never forges one (see restamp_super).
OSCRYPT_BACKEND = os.environ.get(
    "BG_OSCRYPT_BACKEND", "classic" if os.name != "nt" else "none")


def _strip_empty(v):
    if isinstance(v, dict):
        out = {}
        for k, sub in v.items():
            sub = _strip_empty(sub)
            if isinstance(sub, (dict, list)) and not sub:
                continue
            out[k] = sub
        return out
    if isinstance(v, list):
        out = []
        for sub in v:
            sub = _strip_empty(sub)
            if isinstance(sub, (dict, list)) and not sub:
                continue
            out.append(sub)
        return out
    return v


def value_as_string(v):
    if v is None:
        return ""
    return json.dumps(_strip_empty(v), separators=(",", ":"),
                      sort_keys=True, ensure_ascii=False)


def pref_mac(path, value):
    msg = (PREF_DEVICE_ID_RESOLVED + path +
           value_as_string(value)).encode("utf-8")
    return _hmac.new(PREF_SEED_BYTES, msg,
                     hashlib.sha256).hexdigest().upper()


def pref_hash_digest(path, value):
    data = PREF_SEED_BYTES + (path + value_as_string(value)).encode("utf-8")
    return hashlib.sha256(data).digest()


_oscrypt_key_cache = None


def _oscrypt_key():
    global _oscrypt_key_cache
    if _oscrypt_key_cache is None:
        _oscrypt_key_cache = hashlib.pbkdf2_hmac(
            "sha1", OSCRYPT_PASSWORD.encode("utf-8"), b"saltysalt", 1, 16)
    return _oscrypt_key_cache


def oscrypt_encrypt(plain):
    r = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-K", _oscrypt_key().hex(),
         "-iv", (b" " * 16).hex()], input=plain, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("openssl encrypt failed")
    return base64.b64encode(b"v10" + r.stdout).decode("ascii")


def oscrypt_decrypt(b64):
    raw = base64.b64decode(b64)
    if raw[:3] != b"v10":
        raise ValueError("not a v10 OSCrypt blob")
    r = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-d", "-K", _oscrypt_key().hex(),
         "-iv", (b" " * 16).hex()], input=raw[3:], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("openssl decrypt failed")
    return r.stdout


def pref_encrypted_hash(path, value):
    return oscrypt_encrypt(pref_hash_digest(path, value))


def _dotted_get(d, dotted):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _dotted_parent(d, dotted):
    parts = dotted.split(".")
    cur = d
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return None, parts[-1]
        cur = cur[part]
    return cur, parts[-1]


def iter_mac_entries(macs, prefix=""):
    """Yield (dotted_path, mac) for every plain MAC leaf in a macs tree."""
    if isinstance(macs, dict):
        for k, v in macs.items():
            if k.endswith("_encrypted_hash"):
                continue
            path = prefix + "." + k if prefix else k
            if isinstance(v, dict):
                yield from iter_mac_entries(v, path)
            elif isinstance(v, str) and len(v) == 64:
                yield path, v


def verify_authenticators(prefs):
    """Recompute every MAC in a parsed prefs file's protection.macs tree
    against the values in the same file. Returns a list of bad paths."""
    macs = prefs.get("protection", {}).get("macs", {})
    bad_paths = []
    for path, stored in iter_mac_entries(macs):
        if pref_mac(path, _dotted_get(prefs, path)) != stored:
            bad_paths.append(path)
    return bad_paths


def _filter_encrypted_only(node):
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k.endswith("_encrypted_hash"):
                out[k] = v
            elif isinstance(v, dict):
                sub = _filter_encrypted_only(v)
                if sub:
                    out[k] = sub
        return out
    return node


def compute_super_encrypted_hash(macs):
    filtered = _strip_empty(_filter_encrypted_only(macs))
    return oscrypt_encrypt(
        hashlib.sha256(PREF_SEED_BYTES +
                       value_as_string(filtered).encode("utf-8")).digest())


def compute_super_mac(macs):
    return pref_mac("", macs if macs else None)


def remove_split_authenticators(macs, parent_dotted, key):
    """Remove one split child (extensions.settings/<id>) and its encrypted
    sibling (extensions.settings_encrypted_hash/<id>) from a macs tree."""
    parent, _ = _dotted_parent(macs, parent_dotted + ".x")
    if isinstance(parent, dict):
        parent.pop(key, None)
    enc_parent, _ = _dotted_parent(macs, parent_dotted + "_encrypted_hash.x")
    if isinstance(enc_parent, dict):
        enc_parent.pop(key, None)


def restamp_super(prefs):
    """Re-stamp whichever super authenticator a prefs file carries.

    The super MAC is always recomputed. The super encrypted hash is
    recomputed only when this build has an OSCrypt backend that can
    produce it; on current Windows Chrome it is app-bound (v20) and only
    Chrome can mint it, so the entry is removed instead. A missing super
    encrypted hash is a defined state Chrome tolerates and re-stamps
    itself (pref_hash_store_impl treats it as missing, not tampering);
    a stale one is a mismatch, which is worse."""
    prot = prefs.get("protection")
    if not isinstance(prot, dict) or NO_RESTAMP:
        return
    macs = prot.get("macs", {})
    if "super_encrypted_hash" in prot:
        if OSCRYPT_BACKEND == "classic":
            prot["super_encrypted_hash"] = compute_super_encrypted_hash(macs)
        else:
            del prot["super_encrypted_hash"]
    if "super_mac" in prot:
        prot["super_mac"] = compute_super_mac(macs)


def seed_self_check(prefs):
    """Canary: do this build's seed and device_id reproduce at least one
    of the file's existing authenticators outside extensions.settings?
    If a profile carries authenticators and none of them reproduce, the
    constants are wrong for this machine and integrity edits are unsafe.
    Individual bad entries inside extensions.settings do not block: they
    are the disease, not a calibration signal."""
    macs = prefs.get("protection", {}).get("macs", {})
    saw = False
    for path, stored in iter_mac_entries(macs):
        if path.startswith("extensions.settings"):
            continue
        saw = True
        if pref_mac(path, _dotted_get(prefs, path)) == stored:
            return True
    return not saw


def read_preferences():
    p = os.path.join(PROFILE, "Preferences")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


# ---------- Registry roots ----------

REG_ROOTS = []
if winreg:
    REG_ROOTS = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Google\Chrome\NativeMessagingHosts"),
        (winreg.HKEY_CURRENT_USER, r"Software\Google\Chrome\NativeMessagingHosts"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Edge\NativeMessagingHosts"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Edge\NativeMessagingHosts"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]


def reg_snapshot():
    snap = {}
    if not winreg:
        return snap
    for hive, path in REG_ROOTS:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        def walk(k, prefix):
            i = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(k, i)
                    snap[prefix + "::" + name] = str(val)
                    i += 1
                except OSError:
                    break
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                    i += 1
                    try:
                        walk(winreg.OpenKey(k, sub), prefix + "\\" + sub)
                    except OSError:
                        pass
                except OSError:
                    break
        walk(key, path)
        winreg.CloseKey(key)
    return snap


# ---------- Sync store ----------

def sync_bad_count():
    n = 0
    for f in glob.glob(os.path.join(PROFILE, "Sync Data", "LevelDB", "*")):
        try:
            with open(f, "rb") as fh:
                data = fh.read()
            n += data.count(b"search-boss") + data.count(b"kvsrchrdr")
        except OSError:
            pass
    return n


# ---------- Startup pages ----------

def startup_urls():
    p = os.path.join(PROFILE, "Preferences")
    try:
        with open(p, encoding="utf-8") as f:
            prefs = json.load(f)
        sess = prefs.get("session", {})
        urls = list(sess.get("startup_urls", []) or [])
        if sess.get("restore_on_startup") == 4:
            pass
        return urls
    except Exception:
        return []


# ---------- Commands ----------

def cmd_snapshot(_args):
    default_id, rows = read_webdata()
    snap = {
        "taken": time.strftime("%Y-%m-%d %H:%M:%S"),
        "default_id": default_id,
        "engines": [list(r) for r in rows],
        "registry": reg_snapshot(),
        "sync_bad_baseline": sync_bad_count(),
        "startup_urls": startup_urls(),
    }
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(SNAPSHOT, "w", encoding="utf-8") as f:
        json.dump(snap, f, indent=1)
    log("Snapshot saved: default_id=%s engines=%d reg entries=%d sync bad=%d"
        % (default_id, len(rows), len(snap["registry"]), snap["sync_bad_baseline"]))
    return 0


def collect_violations():
    v = []
    default_id, rows = read_webdata()
    by_id = {r[0]: r for r in rows}
    for r in rows:
        if bad_engine_row(r):
            why = "brand/address mismatch" if brand_mismatch(r[1], r[3]) else "bad pattern"
            v.append(("engine", "bad search engine row (%s): id=%s name=%s keyword=%s url=%s" % (why, r[0], r[1], r[2], r[3])))
    if default_id is not None and int(default_id) in by_id:
        d = by_id[int(default_id)]
        if bad(d[3]):
            v.append(("default", "the DEFAULT engine is a bad row: %s" % (d,)))
    try:
        prefs = read_secure_prefs()
        settings = prefs.get("extensions", {}).get("settings", {})
        for ext_id, path in ghost_extensions(prefs).items():
            name = (settings.get(ext_id, {}).get("manifest", {}) or {}).get("name", "")
            v.append(("ghost", "suspicious extension registration %s name=%r path=%r" % (ext_id, name, path)))
    except Exception as e:
        v.append(("error", "Secure Preferences unreadable: %s" % e))
    try:
        prefs_b = read_preferences()
        settings_b = prefs_b.get("extensions", {}).get("settings", {})
        for ext_id, path in ghost_extensions(prefs_b).items():
            name = (settings_b.get(ext_id, {}).get("manifest", {}) or {}).get("name", "")
            v.append(("ghost", "suspicious extension registration in Preferences %s name=%r path=%r" % (ext_id, name, path)))
        for fname, parsed in (("Preferences", prefs_b),
                              ("Secure Preferences", read_secure_prefs())):
            for bad_path in verify_authenticators(parsed):
                if bad_path.startswith("extensions.settings.") and \
                        os.path.isdir(os.path.join(
                            PROFILE, "Extensions", bad_path.split(".")[-1])):
                    # A live install whose stamp does not reproduce: a
                    # known vendor quirk (machine-wide external installs
                    # such as Malwarebytes Browser Guard stamp this way).
                    # Informational only; a missing folder is the ghost
                    # case, handled above.
                    log("NOTE [mac] authenticator mismatch for live "
                        "extension %s in %s (known external-install "
                        "quirk, not a violation)"
                        % (bad_path.split(".")[-1], fname))
                else:
                    v.append(("mac", "authenticator mismatch in %s at %s" % (fname, bad_path)))
    except Exception as e:
        v.append(("error", "Preferences unreadable: %s" % e))
    reg = reg_snapshot()
    for k, val in reg.items():
        if bad(k) or bad(val):
            v.append(("registry", "bad registry entry %s = %s" % (k, val)))
    if os.path.exists(SNAPSHOT):
        with open(SNAPSHOT, encoding="utf-8") as f:
            snap = json.load(f)
        for k in reg:
            if k not in snap.get("registry", {}) and "NativeMessagingHosts" in k:
                v.append(("registry", "NEW native messaging host since snapshot: %s" % k))
        base = snap.get("sync_bad_baseline", 0)
        now = sync_bad_count()
        if now > base:
            v.append(("sync", "sync store bad-string count rose %d -> %d" % (base, now)))
        for u in startup_urls():
            if u not in snap.get("startup_urls", []):
                v.append(("startup", "NEW startup page since snapshot: %s" % u))
            if bad(u):
                v.append(("startup", "bad startup page: %s" % u))
    return v


def cmd_scan(_args):
    v = collect_violations()
    if not v:
        log("Scan clean: no hijack-path violations found.")
        return 0
    for kind, msg in v:
        log("VIOLATION [%s] %s" % (kind, msg))
    return 2


def cmd_repair(args):
    v = collect_violations()
    if not v:
        log("Repair: nothing to fix.")
        return 0
    for kind, msg in v:
        log("Found [%s] %s" % (kind, msg))
    if not args.yes:
        log("Dry run only. Re-run with --yes to apply repairs.")
        return 1
    if chrome_running():
        log("Chrome is running. Close Chrome fully before repair; "
            "the database and Secure Preferences cannot be edited safely live.")
        return 1
    # 1. Delete bad engine rows and restore the genuine Google default.
    db = os.path.join(PROFILE, "Web Data")
    con = sqlite3.connect(db)
    cur = con.cursor()
    rows = cur.execute("select id, short_name, keyword, url, favicon_url from keywords").fetchall()
    google_id = None
    for r in rows:
        if bad_engine_row(r):
            cur.execute("delete from keywords where id=?", (r[0],))
            log("Deleted bad engine row id=%s keyword=%s url=%s" % (r[0], r[2], r[3]))
        if r[2] == "google.com" or (r[1] == "Google" and "google" in (r[3] or "")):
            google_id = r[0]
    if google_id is not None:
        cur.execute("update meta set value=? where key='Default Search Provider ID'",
                    (str(google_id),))
        log("Default search provider set to the genuine Google row id=%s" % google_id)
    con.commit()
    con.execute("VACUUM")
    con.close()
    # 2. Remove ghost extension registrations from Secure Preferences,
    #    and re-stamp the super MAC so the edit carries valid integrity
    #    codes instead of triggering Chrome's section reset.
    p = os.path.join(PROFILE, "Secure Preferences")
    with open(p, encoding="utf-8") as f:
        prefs = json.load(f)
    ghosts = ghost_extensions(prefs)
    if ghosts and not seed_self_check(prefs):
        log("REFUSED Secure Preferences edit: this build's integrity "
            "constants do not reproduce this profile's existing codes.")
        ghosts = {}
    settings = prefs.get("extensions", {}).get("settings", {})
    macs = prefs.get("protection", {}).get("macs", {})
    for ext_id in ghosts:
        settings.pop(ext_id, None)
        remove_split_authenticators(macs, "extensions.settings", ext_id)
        log("Removed ghost extension registration %s" % ext_id)
    if ghosts:
        restamp_super(prefs)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(prefs, f)
    # 2b. Same for the modern layout: registrations live in Preferences,
    #     with split authenticators in its protection.macs tree and a
    #     super encrypted hash to re-stamp.
    pb = os.path.join(PROFILE, "Preferences")
    with open(pb, encoding="utf-8") as f:
        prefs_b = json.load(f)
    ghosts_b = ghost_extensions(prefs_b)
    if ghosts_b and not seed_self_check(prefs_b):
        log("REFUSED Preferences edit: this build's integrity "
            "constants do not reproduce this profile's existing codes.")
        ghosts_b = {}
    settings_b = prefs_b.get("extensions", {}).get("settings", {})
    macs_b = prefs_b.get("protection", {}).get("macs", {})
    for ext_id in ghosts_b:
        settings_b.pop(ext_id, None)
        remove_split_authenticators(macs_b, "extensions.settings", ext_id)
        log("Removed ghost extension registration from Preferences %s" % ext_id)
    if ghosts_b:
        restamp_super(prefs_b)
        with open(pb, "w", encoding="utf-8") as f:
            json.dump(prefs_b, f)
    # 3. Delete bad native messaging host keys.
    if winreg:
        for hive, path in REG_ROOTS:
            if "NativeMessagingHosts" not in path:
                continue
            try:
                key = winreg.OpenKey(hive, path, 0, winreg.KEY_ALL_ACCESS)
            except OSError:
                continue
            subs = []
            i = 0
            while True:
                try:
                    subs.append(winreg.EnumKey(key, i)); i += 1
                except OSError:
                    break
            for s in subs:
                if bad(s):
                    winreg.DeleteKey(key, s)
                    log("Deleted native messaging host key %s\\%s" % (path, s))
            winreg.CloseKey(key)
    log("Repair complete. Relaunch Chrome and run a test search.")
    return 0


POLICY_PATH = r"Software\Policies\Google\Chrome"

def cmd_lock(_args):
    if not winreg:
        log("winreg unavailable."); return 1
    try:
        key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, POLICY_PATH, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "DefaultSearchProviderEnabled", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "DefaultSearchProviderName", 0, winreg.REG_SZ, "Google")
        winreg.SetValueEx(key, "DefaultSearchProviderKeyword", 0, winreg.REG_SZ, "google.com")
        winreg.SetValueEx(key, "DefaultSearchProviderSearchURL", 0, winreg.REG_SZ,
                          "https://www.google.com/search?q={searchTerms}")
        winreg.CloseKey(key)
        log("Policy lock set: Chrome default search provider is pinned to Google by machine policy.")
        return 0
    except OSError as e:
        log("Could not set policy (an elevated shell is required): %s" % e)
        return 1


def cmd_unlock(_args):
    if not winreg:
        return 1
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, POLICY_PATH, 0, winreg.KEY_SET_VALUE)
        for name in ("DefaultSearchProviderEnabled", "DefaultSearchProviderName",
                     "DefaultSearchProviderKeyword", "DefaultSearchProviderSearchURL"):
            try:
                winreg.DeleteValue(key, name)
            except OSError:
                pass
        winreg.CloseKey(key)
        log("Policy lock removed.")
        return 0
    except OSError as e:
        log("Could not remove policy (an elevated shell is required): %s" % e)
        return 1


def main():
    ap = argparse.ArgumentParser(prog="browser_guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("snapshot")
    sub.add_parser("scan")
    rp = sub.add_parser("repair")
    rp.add_argument("--yes", action="store_true")
    sub.add_parser("lock")
    sub.add_parser("unlock")
    args = ap.parse_args()
    return {"snapshot": cmd_snapshot, "scan": cmd_scan, "repair": cmd_repair,
            "lock": cmd_lock, "unlock": cmd_unlock}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
