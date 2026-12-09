"""SQLite store for window log and alerts (read by the dashboard)."""
import sqlite3
import time

DB = "data/guard.db"

WINDOW_COLS = {
    "ts": "REAL", "confidence": "REAL", "ransomware": "INT", "files_created": "INT", "files_modified": "INT",
    "files_renamed": "INT", "files_deleted": "INT", "entropy_jumps": "INT", "new_high_entropy": "INT",
    "avg_entropy": "REAL", "max_entropy": "REAL", "cpu": "REAL", "mem": "REAL", "pid": "INT",
}


def conn(path=DB):
    c = sqlite3.connect(path, timeout=10)
    cols = ", ".join(f"{k} {v}" for k, v in WINDOW_COLS.items())
    c.execute(f"CREATE TABLE IF NOT EXISTS windows({cols})")
    have = {r[1] for r in c.execute("PRAGMA table_info(windows)")}
    for k, v in WINDOW_COLS.items():           # migrate databases created by older versions
        if k not in have:
            c.execute(f"ALTER TABLE windows ADD COLUMN {k} {v}")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts(
        ts REAL, confidence REAL, severity TEXT, pid INT, process TEXT, cmdline TEXT,
        action TEXT, quarantined INT, detect_ms REAL, response_ms REAL)""")
    return c


def log_window(c, feats, res, meta=None):
    pid = (meta or {}).get("top_writer_pid")
    c.execute("""INSERT INTO windows(ts, confidence, ransomware, files_created, files_modified, files_renamed,
                 files_deleted, entropy_jumps, new_high_entropy, avg_entropy, max_entropy, cpu, mem, pid)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (time.time(), res["confidence"], int(res["ransomware"]), feats["files_created"],
               feats["files_modified"], feats["files_renamed"], feats["files_deleted"],
               feats.get("entropy_jumps", 0), feats.get("new_high_entropy", 0), feats["avg_entropy"],
               feats["max_entropy"], feats["cpu_percent"], feats["mem_percent"], pid))
    c.commit()


def log_alert(c, **k):
    c.execute("INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?)",
              (time.time(), k["confidence"], k["severity"], k.get("pid"), k.get("process"), k.get("cmdline"),
               k["action"], k.get("quarantined", 0), k.get("detect_ms"), k.get("response_ms")))
    c.commit()
