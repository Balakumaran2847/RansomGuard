"""Live damage evaluation: run the FULL pipeline (monitor->detect->respond) against each attack and
measure files damaged + time-to-terminate, versus a no-defence baseline.

Damage = original files whose exact content no longer exists anywhere in the sandbox
(i.e. encrypted, deleted, or moved to quarantine as ciphertext).
usage: python eval_response.py <trials> [shard 0|1]
"""
import hashlib
import os
import subprocess
import sys
import time

import pandas as pd

from guard.detector import Detector
from guard.monitor import ActivityMonitor
from guard.response import Responder
from simulator.sandbox import make_sandbox

ROOT = os.path.dirname(os.path.abspath(__file__))
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
SHARD = int(sys.argv[2]) if len(sys.argv) > 2 else -1
SB = os.path.join(ROOT, f"sandbox_resp{SHARD if SHARD >= 0 else ''}")
N_FILES = 200

R = "simulator.ransomware_sim"
V = "simulator.variants_sim"
CASES = [
    ("rename-fast", R, ["--speed", "fast"]), ("rename-medium", R, ["--speed", "medium"]),
    ("rename-slow", R, ["--speed", "slow"]), ("inplace-medium", R, ["--speed", "medium", "--inplace"]),
    ("copydelete-medium", V, ["--mode", "copydelete", "--speed", "medium"]),
    ("partial-medium", V, ["--mode", "partial", "--speed", "medium"]),
    ("xorstream-medium", V, ["--mode", "xorstream", "--speed", "medium"]),
    ("b64evasive-medium", V, ["--mode", "b64evasive", "--speed", "medium"]),
    ("lowslow", V, ["--mode", "lowslow"]),
]
if SHARD >= 0:
    CASES = CASES[SHARD::2]


def snapshot():
    out = {}
    for r, _, fs in os.walk(SB):
        for f in fs:
            if f != ".SANDBOX_OK":
                out[hashlib.md5(open(os.path.join(r, f), "rb").read()).hexdigest()] = 1
    return out


def damage(orig):
    now = {}
    for r, _, fs in os.walk(SB):
        for f in fs:
            try:
                now[hashlib.md5(open(os.path.join(r, f), "rb").read()).hexdigest()] = 1
            except OSError:
                pass
    return sum(1 for h in orig if h not in now)


def trial(name, mod, args, defended, det):
    make_sandbox(SB, n_files=N_FILES)
    qdir = os.path.join(ROOT, "quarantine_eval" + str(SHARD))
    orig = snapshot()
    mon = ActivityMonitor(SB).start() if defended else None
    resp = Responder(SB, quarantine_dir=qdir) if defended else None
    time.sleep(0.4)
    t0 = time.time()
    proc = subprocess.Popen([sys.executable, "-m", mod, SB, *args], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t_kill, detected = None, False
    max_conf, n_flag, last_action = 0.0, 0, "NO_ALERT"
    while proc.poll() is None and time.time() - t0 < 45:
        if defended:
            feats, meta = mon.sample()
            r = det.predict(feats)
            max_conf = max(max_conf, r["confidence"])
            n_flag += int(r["ransomware"])
            if r["ransomware"] and not detected:
                pid = resp.find_suspect(meta["top_writer_pids"])
                act = resp.terminate(pid)
                last_action = f"{act} (pid={pid})"
                resp.quarantine(since_ts=t0 - 1)
                detected = act in ("TERMINATED", "ALREADY_EXITED")
                if detected:
                    t_kill = time.time() - t0
        else:
            time.sleep(0.2)
    proc.wait()
    if mon:
        mon.stop()
    return damage(orig), t_kill, round(max_conf, 2), n_flag, last_action


def main():
    det = Detector()
    rows = []
    for name, mod, args in CASES:
        base = trial(name, mod, args, False, det)[0]
        for i in range(TRIALS):
            dmg, tk, mc, nf, la = trial(name, mod, args, True, det)
            rows.append({"attack": name, "trial": i + 1, "files": N_FILES, "damaged_no_defence": base,
                         "damaged_with_guard": dmg, "terminated": tk is not None,
                         "time_to_terminate_s": round(tk, 2) if tk else None,
                         "max_confidence": mc, "windows_flagged": nf, "last_action": la})
            print(rows[-1], flush=True)
        pd.DataFrame(rows).to_csv(f"results/response_eval{SHARD if SHARD >= 0 else ''}.csv", index=False)


if __name__ == "__main__":
    main()
