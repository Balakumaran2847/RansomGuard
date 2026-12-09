"""Step-by-step self-test of the whole pipeline on THIS computer.

    python diagnose.py              # in-place encryption attack
    python diagnose.py rename       # or: rename | copydelete

It checks, in order: environment -> model -> file-event capture -> attack -> detection -> process lookup ->
termination, prints one line per second, and ends with a verdict that says which stage failed and what to try.
Copy the whole output if you need help.
"""
import ctypes
import os
import platform
import subprocess
import sys
import time

import joblib
import psutil
import sklearn
import watchdog

from guard.detector import Detector
from guard.features import FEATURES
from guard.monitor import ActivityMonitor
from guard.response import Responder
from simulator.sandbox import make_sandbox

ROOT = os.path.dirname(os.path.abspath(__file__))
SB = os.path.join(ROOT, "sandbox_diag")
ATTACKS = {
    "inplace": ("simulator.ransomware_sim", ["--speed", "slow", "--inplace"]),
    "rename": ("simulator.ransomware_sim", ["--speed", "slow"]),
    "copydelete": ("simulator.variants_sim", ["--mode", "copydelete", "--speed", "slow"]),
    # "fast" variants finish before any 1-second monitor can react: they show the known limit, not a bug
    "fast": ("simulator.ransomware_sim", ["--speed", "fast", "--inplace"]),
}
results = {}


def check(key, ok, msg):
    results[key] = ok
    print(("  [PASS] " if ok else "  [FAIL] ") + msg, flush=True)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return hasattr(os, "geteuid") and os.geteuid() == 0


def main():
    kind = sys.argv[1] if len(sys.argv) > 1 else "inplace"
    mod, args = ATTACKS[kind]

    print("\n== 1. Environment")
    print(f"  {platform.platform()} | python {platform.python_version()} | psutil {psutil.__version__} | "
          f"scikit-learn {sklearn.__version__} | watchdog {watchdog.__version__ if hasattr(watchdog, '__version__') else '?'}")
    print(f"  administrator rights: {is_admin()} | project path: {ROOT}")
    low = ROOT.lower()
    if "onedrive" in low:
        print("  [WARN] project is inside OneDrive; cloud sync can interfere with file events. Move it to C:\\ransomware_guard.")

    print("\n== 2. Model")
    try:
        det = Detector()
        n_in = getattr(det.rf, "n_features_in_", None)
        check("model", n_in == len(FEATURES), f"model expects {n_in} features, code provides {len(FEATURES)}")
    except Exception as e:  # noqa: BLE001
        check("model", False, f"could not load models/rf.joblib: {e!r}  -> run: python evaluate.py")
        return summary(kind)

    print("\n== 3. File-event capture (watchdog)")
    make_sandbox(SB, 150)
    mon = ActivityMonitor(SB).start()
    time.sleep(0.5)
    for i in range(5):
        with open(os.path.join(SB, f"probe{i}.txt"), "w") as f:
            f.write("probe " * 50)
    seen = 0
    for _ in range(3):                      # events can arrive a little late on Windows: allow up to 3 windows
        feats, _ = mon.sample()
        seen += feats["files_created"] + feats["files_modified"]
        if seen >= 3:
            break
    check("events", seen >= 3, f"wrote 5 files, monitor saw {seen} create/modify events")

    print("\n== 4. Per-process I/O counters")
    try:
        io = psutil.Process().io_counters()
        check("io", True, f"psutil can read I/O counters (own process wrote {io.write_bytes} bytes)")
    except Exception as e:  # noqa: BLE001
        check("io", False, f"cannot read process I/O counters: {e!r} -> try running as administrator")

    print(f"\n== 5. Live attack ({kind}) with detection and response")
    print("   t  created modified renamed deleted  entropy  jumps  confidence  writer-pid")
    resp = Responder(SB, quarantine_dir=os.path.join(ROOT, "quarantine_diag"))
    proc = subprocess.Popen([sys.executable, "-m", mod, SB, *args], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0, flagged, max_conf, max_ent, writes, action, killed = time.time(), False, 0.0, 0.0, 0, None, False
    for i in range(30):
        feats, meta = mon.sample()
        r = det.predict(feats)
        max_conf, max_ent = max(max_conf, r["confidence"]), max(max_ent, feats["avg_entropy"])
        writes += feats["files_created"] + feats["files_modified"] + feats["files_renamed"]
        print(f"  {i + 1:2d}  {feats['files_created']:7d} {feats['files_modified']:8d} {feats['files_renamed']:7d} "
              f"{feats['files_deleted']:7d}  {feats['avg_entropy']:7.2f}  {feats['entropy_jumps']:5d}  "
              f"{r['confidence']:9.2f}  {meta['top_writer_pid']}", flush=True)
        if r["ransomware"] and not flagged:
            flagged = True
            pid = resp.find_suspect(meta.get("top_writer_pids", []))
            name, cmd = resp.describe(pid)
            print(f"      >> ALERT. busiest writers: {meta.get('top_writer_pids', [])[:4]} | suspect in sandbox: "
                  f"pid={pid} name={name}", flush=True)
            action = resp.terminate(pid)
            print(f"      >> terminate({pid}) returned {action}", flush=True)
            time.sleep(0.5)
            killed = proc.poll() is not None
        if proc.poll() is not None and (flagged or i > 6):
            break
    mon.stop()
    if proc.poll() is None:
        proc.kill()

    check("attack_events", writes > 5, f"monitor counted {writes} file events during the attack")
    check("entropy", max_ent > 6.5, f"highest average entropy seen = {max_ent:.2f} (encrypted data is about 8)")
    check("detect", flagged, f"model raised an alert (highest confidence {max_conf:.2f})")
    stopped = action == "TERMINATED" and killed
    msg = f"attack process stopped by the guard (action: {action})"
    if not stopped and flagged and proc.poll() is not None:
        msg = (f"the attack had already finished before the guard could act (action: {action}). "
               "Fast attacks outrun a 1-second monitor; try 'python diagnose.py inplace' for a slower one")
    check("kill", stopped, msg)
    summary(kind)


def summary(kind):
    print("\n== Verdict")
    hints = {
        "model": "Run: python evaluate.py   (rebuilds the models for your installed scikit-learn).",
        "events": "The monitor is not receiving file events. Move the project out of OneDrive/network folders, "
                  "then check antivirus is not blocking Python.",
        "attack_events": "The attack ran but no file changes were counted. Antivirus may have blocked the simulator; "
                         "add the project folder to its exclusions.",
        "entropy": "Files changed but did not look encrypted, or could not be read while being written. "
                   "Add the folder to the antivirus exclusions and retry.",
        "detect": "Events and entropy look right but the model said normal. Retrain on this machine: "
                  "python collect_dataset.py 4 base; python collect_dataset.py 4 inplace; python collect_eval.py 3 a; "
                  "python collect_eval.py 3 b; python evaluate.py",
        "kill": "An alert fired but the process was not stopped. See the 'terminate' line above: "
                "ALREADY_EXITED = the attack finished before the guard could react (use a slower attack); "
                "ALERT_ONLY_NO_SUSPECT = no process was found working inside the sandbox folder; "
                "ACCESS_DENIED = run VS Code as administrator; SKIPPED_SAFE_PROCESS = the guard refused to kill a protected app.",
    }
    bad = [k for k in hints if k in results and not results[k]]
    if not bad and results:
        print("  Everything passed: the pipeline works on this computer.")
    for k in bad:
        print(f"  FIRST FAILURE -> {k}: {hints[k]}")
        break
    print()


if __name__ == "__main__":
    main()
