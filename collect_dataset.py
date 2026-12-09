"""Run the monitor while benign / simulated-ransomware scenarios execute; label every window."""
import random
import subprocess
import sys
import time

import pandas as pd

from guard.monitor import ActivityMonitor
from simulator.sandbox import make_sandbox

import os
ROOT = os.path.dirname(os.path.abspath(__file__))
SANDBOX = os.path.join(ROOT, "sandbox_" + (sys.argv[2] if len(sys.argv) > 2 else "base"))


def scenario(kind, arg):
    cmd = [sys.executable, "-m"]
    if kind == "benign":
        cmd += ["simulator.benign_sim", SANDBOX, "--duration", "8", "--intensity", arg]
    elif kind == "ransom":
        cmd += ["simulator.ransomware_sim", SANDBOX, "--speed", arg]
    else:  # ransom-inplace: no rename, extension unchanged
        cmd += ["simulator.ransomware_sim", SANDBOX, "--speed", arg, "--inplace"]
    return subprocess.Popen(cmd, cwd=ROOT)


def main(rounds=8, variant="base"):
    rows = []
    for r in range(rounds):
        plan = {"base": [("benign", "idle"), ("benign", "normal"), ("benign", "busy"),
                         ("ransom", "fast"), ("ransom", "medium"), ("ransom", "slow")],
                "inplace": [("benign", "normal"), ("benign", "busy"),
                            ("inplace", "fast"), ("inplace", "medium"), ("inplace", "slow")]}[variant]
        for kind, arg in plan:
            make_sandbox(SANDBOX, n_files=random.randint(80, 160))
            mon = ActivityMonitor(SANDBOX, window=1.0).start()
            time.sleep(0.5)
            proc = scenario(kind, arg)
            while proc.poll() is None:
                feats, _ = mon.sample()
                rows.append({**feats, "label": int(kind != "benign"), "scenario": f"{kind}-{arg}"})
            for _ in range(1):  # trailing window
                feats, _ = mon.sample()
                rows.append({**feats, "label": int(kind != "benign"), "scenario": f"{kind}-{arg}"})
            mon.stop()
        pd.DataFrame(rows).to_csv(f"data/dataset_{variant}.csv", index=False)
        print(f"round {r+1}/{rounds} done, {len(rows)} windows", flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8, sys.argv[2] if len(sys.argv) > 2 else "base")
