"""Benign user/application activity, including hard negatives (zip, bulk copy)."""
import argparse
import os
import random
import shutil
import time
import zipfile

from .sandbox import WORDS, assert_sandbox, list_files


def run(sandbox, duration=10, intensity="normal"):
    assert_sandbox(sandbox)
    pause = {"idle": (0.5, 1.5), "normal": (0.05, 0.3), "busy": (0.0, 0.05)}[intensity]
    end = time.time() + duration
    n = 0
    while time.time() < end:
        files = [f for f in list_files(sandbox) if not f.endswith((".zip", ".locked"))]
        if not files:
            break
        p = random.choice(files)
        action = random.choices(
            ["edit", "create", "copy", "rename", "delete", "zip", "read"],
            weights=[40, 20, 10, 8, 5, 5, 12])[0]
        n += 1
        try:
            if action == "edit":
                with open(p, "a") as f:
                    f.write(" " + " ".join(random.choices(WORDS, k=random.randint(5, 80))))
            elif action == "create":
                with open(os.path.join(os.path.dirname(p), f"new{n}_{int(time.time()*1000)}.txt"), "w") as f:
                    f.write(" ".join(random.choices(WORDS, k=random.randint(50, 600))))
            elif action == "copy":
                shutil.copy(p, p + ".copy.bak")
            elif action == "rename":  # same extension, like a user renaming
                base, ext = os.path.splitext(p)
                os.replace(p, f"{base}_v{n}{ext}")
            elif action == "delete":
                os.remove(p)
            elif action == "zip":  # high entropy but legitimate (hard negative)
                with zipfile.ZipFile(os.path.join(sandbox, f"archive{n}.zip"), "w", zipfile.ZIP_DEFLATED) as z:
                    z.write(p, os.path.basename(p))
            else:
                open(p).read()
        except OSError:
            pass
        time.sleep(random.uniform(*pause))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("sandbox")
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--intensity", default="normal")
    a = ap.parse_args()
    run(a.sandbox, a.duration, a.intensity)
