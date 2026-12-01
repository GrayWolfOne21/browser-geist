import sqlite3, shutil, os, sys
# Profile and scratch paths follow the caller's environment, so the
# packaged copy runs on any machine: BG_PROFILE wins, then the default
# per-user Chrome profile. The scratch copy lives beside this script.
base = os.environ.get(
    "BG_PROFILE",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data\Default"))
tmp = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "webdata-copy.db")
try:
    shutil.copy(os.path.join(base, "Web Data"), tmp)
    for ext in ("-wal", "-shm"):
        p = os.path.join(base, "Web Data" + ext)
        if os.path.exists(p):
            shutil.copy(p, tmp + ext)
    con = sqlite3.connect(tmp)
    cur = con.cursor()
    meta = dict(cur.execute("select key,value from meta").fetchall())
    rows = cur.execute("select short_name,keyword,url from keywords").fetchall()
    bad = [r for r in rows if "search-boss" in str(r) or "kvsrchrdr" in str(r)]
    print("default_id=%s bad=%d total=%d" % (meta.get("Default Search Provider ID"), len(bad), len(rows)))
    for r in bad:
        print("BADROW:", r)
    con.close()
except Exception as e:
    print("error:", e)
