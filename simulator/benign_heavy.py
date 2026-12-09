"""Heavy legitimate workloads that LOOK suspicious (hard negatives) - for false-positive testing.

  zipbulk   : compress many files into archives (high-entropy output, many writes)
  mediawrite: save already-compressed media (jpg/mp4-like random bytes) - high entropy, legit
  backup    : bulk copy of the whole tree to a backup folder
  massrename: rename hundreds of files (same extension) e.g. photo organiser
  compile   : thousands of tiny file writes (build artifacts / package install)
  logrotate : rotate+compress logs, delete originals
  sync      : cloud-sync style: rewrite many files with similar content
"""
import argparse
import os
import random
import shutil
import time
import zipfile

from .sandbox import WORDS, assert_sandbox, list_files


def run(sandbox, mode, duration=10):
    assert_sandbox(sandbox)
    end = time.time() + duration
    n = 0
    while time.time() < end:
        files = [f for f in list_files(sandbox) if os.path.isfile(f)]
        if not files:
            break
        n += 1
        try:
            if mode == "zipbulk":
                with zipfile.ZipFile(os.path.join(sandbox, f"bulk{n}.zip"), "w", zipfile.ZIP_DEFLATED) as z:
                    for p in random.sample(files, min(20, len(files))):
                        z.write(p, os.path.basename(p))
                time.sleep(0.05)
            elif mode == "mediawrite":
                with open(os.path.join(sandbox, f"photo{n}.jpg"), "wb") as f:
                    f.write(os.urandom(random.randint(20_000, 120_000)))
                time.sleep(random.uniform(0.02, 0.15))
            elif mode == "backup":
                dst = os.path.join(sandbox, f"backup{n}")
                os.makedirs(dst, exist_ok=True)
                for p in random.sample(files, min(30, len(files))):
                    shutil.copy(p, os.path.join(dst, os.path.basename(p)))
                time.sleep(0.2)
            elif mode == "massrename":
                for p in random.sample(files, min(15, len(files))):
                    b, e = os.path.splitext(p)
                    os.replace(p, f"{b}_r{n}{e}")
                time.sleep(0.1)
            elif mode == "compile":
                d = os.path.join(sandbox, "build")
                os.makedirs(d, exist_ok=True)
                for i in range(25):
                    with open(os.path.join(d, f"obj{n}_{i}.o.txt"), "w") as f:
                        f.write(" ".join(random.choices(WORDS, k=40)))
                time.sleep(0.05)
            elif mode == "logrotate":
                p = random.choice(files)
                with zipfile.ZipFile(p + ".1.zip", "w", zipfile.ZIP_DEFLATED) as z:
                    z.write(p, os.path.basename(p))
                os.remove(p)
                time.sleep(0.05)
            elif mode == "sync":
                for p in random.sample(files, min(15, len(files))):
                    if p.endswith(".zip"):
                        continue
                    with open(p, "a") as f:
                        f.write(" " + " ".join(random.choices(WORDS, k=10)))
                time.sleep(0.1)
        except OSError:
            pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("sandbox")
    ap.add_argument("--mode", required=True,
                    choices=["zipbulk", "mediawrite", "backup", "massrename", "compile", "logrotate", "sync"])
    ap.add_argument("--duration", type=int, default=10)
    a = ap.parse_args()
    run(a.sandbox, a.mode, a.duration)
