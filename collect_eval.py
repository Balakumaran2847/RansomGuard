"""Collect TEST-ONLY data: unseen attack variants + heavy benign workloads."""
import os
import random
import subprocess
import sys
import time

import pandas as pd

from guard.monitor import ActivityMonitor
from simulator.sandbox import make_sandbox

ROOT = os.path.dirname(os.path.abspath(__file__))
TAG = sys.argv[2] if len(sys.argv) > 2 else "a"
SANDBOX = os.path.join(ROOT, f"sandbox_eval_{TAG}")
ATTACKS = [("copydelete", "fast"), ("copydelete", "medium"), ("partial", "fast"), ("partial", "medium"),
           ("xorstream", "medium"), ("b64evasive", "medium"), ("lowslow", "slow")]
BENIGN = ["zipbulk", "mediawrite", "backup", "massrename", "compile", "logrotate", "sync"]
PLAN = {"a": [("attack",) + a for a in ATTACKS], "b": [("benign", b, "-") for b in BENIGN]}[TAG]


def launch(kind, mode, speed):
    base = [sys.executable, "-m"]
    if kind == "attack":
        return subprocess.Popen(base + ["simulator.variants_sim", SANDBOX, "--mode", mode, "--speed", speed], cwd=ROOT)
    return subprocess.Popen(base + ["simulator.benign_heavy", SANDBOX, "--mode", mode, "--duration", "9"], cwd=ROOT)


def main(rounds):
    rows = []
    for r in range(rounds):
        for kind, mode, speed in PLAN:
            make_sandbox(SANDBOX, n_files=random.randint(80, 160))
            mon = ActivityMonitor(SANDBOX).start()
            time.sleep(0.5)
            proc = launch(kind, mode, speed)
            while proc.poll() is None:
                f, _ = mon.sample()
                rows.append({**f, "label": int(kind == "attack"), "scenario": f"{kind}-{mode}" + (f"-{speed}" if speed != "-" else "")})
            f, _ = mon.sample()
            rows.append({**f, "label": int(kind == "attack"), "scenario": f"{kind}-{mode}" + (f"-{speed}" if speed != "-" else "")})
            mon.stop()
        pd.DataFrame(rows).to_csv(f"data/eval_{TAG}.csv", index=False)
        print(f"round {r+1}/{rounds}: {len(rows)} windows", flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]))
