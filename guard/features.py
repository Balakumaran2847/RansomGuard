"""Feature helpers: Shannon entropy and the feature schema shared by all modules."""
import math
import os
from collections import Counter

# --- system metrics: monitored, logged and shown on the dashboard, but NEVER fed to the classifier.
# They depend on the machine (a Windows laptop idles at 90 % RAM, a lab VM at 12 %), so using them would make the
# model fail on any computer other than the one it was trained on.
SYSTEM_FEATURES = ["cpu_percent", "mem_percent", "proc_write_mb", "proc_read_mb", "net_conns"]

# --- file-behaviour features: what is happening to the files. These drive the decision.
FILE_FEATURES = [
    "files_created", "files_modified", "files_renamed", "files_deleted",
    "ext_changes", "write_ops", "avg_entropy", "max_entropy", "high_entropy_ratio",
    "entropy_delta", "dirs_touched",
    # conversion features: ransomware turns EXISTING low-entropy files into high-entropy ones,
    # whereas saving photos / zipping creates NEW files without destroying existing ones
    "entropy_jumps",        # existing files whose entropy rose by > 2 bits this window
    "new_high_entropy",     # newly created files that are high-entropy
    "replaced",             # min(deleted, new_high_entropy): originals replaced by ciphertext copies
    "replace_ratio",        # bytes of new high-entropy files / bytes of deleted files.
                            # ~1.0 for encrypt-and-delete, well below 1 for compress-and-delete (zip/log rotation)
]
BASE_FEATURES = FILE_FEATURES + SYSTEM_FEATURES        # everything the monitor emits
CONTEXT_FEATURES = ["jumps_5", "destroyed_5"]          # rolling 5-window history
FEATURES = FILE_FEATURES + CONTEXT_FEATURES            # classifier inputs only
CTX_WINDOW = 5


def destroyed(row):
    """Files whose original content was converted/replaced this window."""
    return row["entropy_jumps"] + row["replaced"]


def add_context(df, run_col="run"):
    """Training-time rolling features, computed per run (live use: see Detector)."""
    df = df.copy()
    df["_d"] = df["entropy_jumps"] + df["replaced"]
    g = df.groupby(run_col, sort=False)
    df["jumps_5"] = g["entropy_jumps"].transform(lambda x: x.rolling(CTX_WINDOW, min_periods=1).sum())
    df["destroyed_5"] = g["_d"].transform(lambda x: x.rolling(CTX_WINDOW, min_periods=1).sum())
    return df.drop(columns="_d")


def shannon_entropy(data: bytes) -> float:
    """Entropy in bits/byte (0-8). Encrypted/compressed data is close to 8."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path: str, sample: int = 65536) -> float | None:
    """Entropy of the first `sample` bytes of a file (fast, good enough)."""
    try:
        if os.path.getsize(path) == 0:
            return None
        with open(path, "rb") as f:
            return shannon_entropy(f.read(sample))
    except (OSError, PermissionError):
        return None
