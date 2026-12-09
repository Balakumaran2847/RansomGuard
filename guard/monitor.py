"""Module 1 - System Activity Monitoring and Behavioural Data Collection.

Watches a directory with watchdog, samples system/process metrics with psutil
and emits one feature vector per time window (default 1 s).
"""
import os
import threading
import time
from collections import defaultdict

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .features import file_entropy

HIGH_ENTROPY = 7.0  # bits/byte above which content looks encrypted/compressed


class _Handler(FileSystemEventHandler):
    def __init__(self, mon):
        self.m = mon

    def on_created(self, e):
        if not e.is_directory:
            self.m._record("created", e.src_path)

    def on_modified(self, e):
        if not e.is_directory:
            self.m._record("modified", e.src_path)

    def on_deleted(self, e):
        if not e.is_directory:
            self.m._record("deleted", e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self.m._record("renamed", e.dest_path, old=e.src_path)


class ActivityMonitor:
    def __init__(self, watch_dir, window=1.0, log_path=None):
        self.watch_dir = os.path.abspath(watch_dir)
        self.window = window
        self.log_path = log_path
        self._lock = threading.Lock()
        self._events = []
        self._probe_seen = threading.Event()
        self._observer = None
        self._last_entropy = defaultdict(lambda: None)
        self._last_size = {}
        self._prev_io = {}
        psutil.cpu_percent(None)
        self._last_sample = time.time()

    # ---- event intake -------------------------------------------------
    PROBE = ".guard_probe"

    def _record(self, kind, path, old=None):
        if os.path.basename(path) == self.PROBE or (old and os.path.basename(old) == self.PROBE):
            if kind == "created":
                self._probe_seen.set()       # the observer is live; the probe never counts as activity
            return
        with self._lock:
            self._events.append((kind, path, old, time.time()))

    def _baseline(self):
        """Record entropy of existing files so later changes yield an entropy delta."""
        for root, _, files in os.walk(self.watch_dir):
            for f in files:
                path = os.path.join(root, f)
                self._last_entropy[path] = file_entropy(path)
                try:
                    self._last_size[path] = os.path.getsize(path)
                except OSError:
                    pass

    def _warm_up(self, timeout=6.0):
        """Wait until the OS actually delivers file events. On Windows the first events can arrive 1-2 s late,
        which would otherwise hide the start of an attack from the first monitoring windows."""
        probe = os.path.join(self.watch_dir, self.PROBE)
        self._probe_seen.clear()
        try:
            with open(probe, "w") as f:
                f.write("x")
            self._probe_seen.wait(timeout)
        except OSError:
            pass
        finally:
            try:
                os.remove(probe)
            except OSError:
                pass
        time.sleep(0.3)                      # let the probe's delete event arrive (it is ignored too)
        with self._lock:
            self._events = []

    def start(self):
        self._baseline()
        self._observer = Observer()
        self._observer.schedule(_Handler(self), self.watch_dir, recursive=True)
        self._observer.start()
        self._warm_up()
        return self

    def stop(self):
        if self._observer:
            self._observer.stop()
            self._observer.join()

    # ---- per-process I/O (identifies the suspicious PID) --------------
    def _process_io(self):
        """Returns (total_write_mb, total_read_mb, top_writer_pid) since last call."""
        cur, deltas = {}, {}
        me = os.getpid()
        for p in psutil.process_iter(["pid"]):
            if p.pid == me:
                continue
            try:
                io = p.io_counters()
                cur[p.pid] = (io.write_bytes, io.read_bytes)
                if p.pid in self._prev_io:
                    pw, pr = self._prev_io[p.pid]
                    deltas[p.pid] = (io.write_bytes - pw, io.read_bytes - pr)
                elif p.create_time() >= self._last_sample:
                    # process born inside this window: no baseline, so all its I/O is new
                    deltas[p.pid] = (io.write_bytes, io.read_bytes)
            except (psutil.Error, AttributeError, OSError):
                continue
        self._prev_io = cur
        self._last_sample = time.time()
        if not deltas:
            return 0.0, 0.0, None, []
        ranked = [k for k in sorted(deltas, key=lambda k: deltas[k][0], reverse=True) if deltas[k][0] > 0]
        w = sum(max(d[0], 0) for d in deltas.values()) / 1e6
        r = sum(max(d[1], 0) for d in deltas.values()) / 1e6
        return w, r, (ranked[0] if ranked else None), ranked[:8]

    # ---- window -> features -------------------------------------------
    def sample(self):
        """Sleep one window, then return a dict of features + metadata."""
        time.sleep(self.window)
        with self._lock:
            events, self._events = self._events, []

        created = [e for e in events if e[0] == "created"]
        modified = [e for e in events if e[0] == "modified"]
        renamed = [e for e in events if e[0] == "renamed"]
        deleted = [e for e in events if e[0] == "deleted"]

        ents, deltas = [], []
        jumped, new_high, new_high_bytes = set(), 0, 0
        deleted_bytes = sum(self._last_size.pop(e[1], 0) for e in deleted)
        for kind, path, old, _ in created + modified + renamed:
            h = file_entropy(path)
            if h is None:
                continue
            ents.append(h)
            prev = self._last_entropy[path] if old is None else self._last_entropy[old]
            if prev is not None:
                deltas.append(h - prev)
                if h - prev > 2.0:
                    jumped.add(path)          # unique files converted this window
            elif kind == "created" and h > HIGH_ENTROPY:
                new_high += 1
                try:
                    new_high_bytes += os.path.getsize(path)
                except OSError:
                    pass
            self._last_entropy[path] = h
            try:
                self._last_size[path] = os.path.getsize(path)
            except OSError:
                pass

        ext_changes = sum(
            1 for _, new, old, _ in renamed
            if os.path.splitext(old)[1] != os.path.splitext(new)[1]
        )
        w_mb, r_mb, pid, top_pids = self._process_io()
        try:
            conns = len(psutil.net_connections())
        except (psutil.Error, OSError):
            conns = 0

        row = {
            "files_created": len(created),
            "files_modified": len(modified),
            "files_renamed": len(renamed),
            "files_deleted": len(deleted),
            "ext_changes": ext_changes,
            "write_ops": len(created) + len(modified),
            "avg_entropy": sum(ents) / len(ents) if ents else 0.0,
            "max_entropy": max(ents) if ents else 0.0,
            "high_entropy_ratio": (sum(h > HIGH_ENTROPY for h in ents) / len(ents)) if ents else 0.0,
            "entropy_delta": sum(deltas) / len(deltas) if deltas else 0.0,
            "dirs_touched": len({os.path.dirname(e[1]) for e in events}),
            "cpu_percent": psutil.cpu_percent(None),
            "mem_percent": psutil.virtual_memory().percent,
            "proc_write_mb": w_mb,
            "proc_read_mb": r_mb,
            "net_conns": conns,
            "entropy_jumps": len(jumped),
            "new_high_entropy": new_high,
            "replaced": min(len(deleted), new_high),
            "replace_ratio": (new_high_bytes / deleted_bytes) if (new_high_bytes and deleted_bytes) else 0.0,
        }
        meta = {"timestamp": time.time(), "top_writer_pid": pid, "top_writer_pids": top_pids}
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(f"{meta['timestamp']:.3f},{pid},{row}\n")
        return row, meta
