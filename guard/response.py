"""Module 3 - automated response: terminate process, quarantine files, restrict access.

SAFETY MODEL (important): the busiest writer on a machine is often a browser, editor or antivirus, not
the ransomware. So the guard never terminates a process just because it writes a lot. A process is only
a suspect if it is demonstrably working inside the protected folder (its command line or working
directory points there, or it holds files open there). Known system/user applications are never
terminated, nor are processes of other users, ourselves, or our ancestors. If no process qualifies the
guard still alerts and quarantines, but does not kill anything.
"""
import os
import shutil
import stat
import time

import psutil

# never terminate these, whatever their I/O looks like (lower-case, without .exe)
SAFE_NAMES = {
    "system", "system idle process", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
    "svchost", "dwm", "explorer", "msmpeng", "mssense", "nissrv", "securityhealthservice", "searchhost",
    "searchindexer", "taskmgr", "conhost", "fontdrvhost", "sihost", "ctfmon", "runtimebroker", "onedrive",
    "chrome", "msedge", "firefox", "brave", "opera", "code", "cursor", "devenv", "teams", "slack", "zoom",
    "whatsapp", "discord", "spotify", "outlook", "winword", "excel", "powerpnt", "notepad", "cmd", "powershell",
    "pwsh", "windowsterminal", "wt", "systemd", "init", "bash", "sshd", "dbus-daemon", "node", "streamlit",
}


def _norm(name):
    n = (name or "").lower()
    return n[:-4] if n.endswith(".exe") else n


class Responder:
    def __init__(self, watch_dir, quarantine_dir="quarantine", dry_run=False):
        self.watch = os.path.normcase(os.path.abspath(watch_dir))
        self.qdir = os.path.abspath(quarantine_dir)
        self.dry_run = dry_run
        os.makedirs(self.qdir, exist_ok=True)
        try:
            self.me_user = psutil.Process().username()
        except psutil.Error:
            self.me_user = None

    # ---- safety ---------------------------------------------------------
    def _protected(self):
        prot = {0, 1, os.getpid()}
        try:
            prot |= {p.pid for p in psutil.Process().parents()}
        except psutil.Error:
            pass
        return prot

    def _unsafe_reason(self, p):
        if p.pid in self._protected():
            return "SKIPPED_PROTECTED"
        try:
            if _norm(p.name()) in SAFE_NAMES:
                return "SKIPPED_SAFE_PROCESS"
            if self.me_user and p.username() != self.me_user:
                return "SKIPPED_OTHER_USER"
        except psutil.Error:
            return "SKIPPED_UNKNOWN"
        return None

    def _in_folder(self, path):
        return os.path.normcase(os.path.abspath(path)).startswith(self.watch)

    def _works_in_folder(self, p, check_open_files):
        """True if the process is demonstrably operating on the protected folder."""
        try:
            if any(self.watch in os.path.normcase(a) or os.path.basename(self.watch) in a.lower()
                   for a in p.cmdline()[1:]):
                return True
            if self._in_folder(p.cwd()):
                return True
            if check_open_files and any(self._in_folder(f.path) for f in p.open_files()):
                return True
        except (psutil.Error, OSError):
            pass
        return False

    def _candidate(self, p, check_open_files):
        """(pid, write_bytes) if p is a legitimate suspect (safe to act on and working in the folder), else None."""
        if self._unsafe_reason(p) or not self._works_in_folder(p, check_open_files):
            return None
        try:
            return p.pid, p.io_counters().write_bytes
        except (psutil.Error, AttributeError, OSError):
            return p.pid, 0

    def find_suspect(self, top_writer_pids):
        """Return the PID most likely to be the ransomware, or None. Never returns a safe process.

        Fast path: examine only the busiest writers (milliseconds). The attacker is almost always among them, and
        scanning every process on Windows can take seconds, by which time a fast attack has already finished.
        Fallback: scan all processes."""
        cands = {}
        for pid in list(top_writer_pids or []):
            try:
                c = self._candidate(psutil.Process(pid), check_open_files=True)
            except psutil.Error:
                continue
            if c:
                cands[c[0]] = c[1]
        if not cands:
            for p in psutil.process_iter(["pid", "status"]):
                if p.info["status"] == psutil.STATUS_ZOMBIE:
                    continue
                c = self._candidate(p, check_open_files=False)
                if c:
                    cands[c[0]] = c[1]
        if not cands:
            return None
        # a launcher (e.g. a venv python.exe stub) and its worker share a command line: prefer the real writer
        return max(cands, key=cands.get)

    def describe(self, pid):
        try:
            p = psutil.Process(pid)
            return p.name(), " ".join(p.cmdline())[:200]
        except (psutil.Error, TypeError):
            return None, None

    def terminate(self, pid):
        """Terminate a verified suspicious process (and its children). Returns an action label."""
        if pid is None:
            return "ALERT_ONLY_NO_SUSPECT"
        try:
            p = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return "ALREADY_EXITED"
        reason = self._unsafe_reason(p)
        if reason:
            return reason
        if self.dry_run:
            return "DRY_RUN_WOULD_KILL"
        try:
            kids = p.children(recursive=True)
            for c in kids:
                try:
                    c.kill()
                except psutil.Error:
                    pass
            p.terminate()
            deadline = time.time() + 1.0
            while time.time() < deadline:          # a killed child awaiting its parent shows up as a zombie
                try:
                    if p.status() == psutil.STATUS_ZOMBIE:
                        break
                except psutil.NoSuchProcess:
                    break
                time.sleep(0.01)
            else:
                p.kill()
            # if this process was a launcher stub, its parent may be the real owner of the cmdline: handled by children kill
            return "TERMINATED"
        except psutil.NoSuchProcess:
            return "ALREADY_EXITED"
        except psutil.AccessDenied:
            return "ACCESS_DENIED"

    def quarantine(self, since_ts, entropy_min=7.0):
        """Move files changed since `since_ts` whose content looks encrypted into quarantine/."""
        from .features import file_entropy
        moved = 0
        for root, _, files in os.walk(self.watch):
            for f in files:
                path = os.path.join(root, f)
                try:
                    if os.path.getmtime(path) < since_ts:
                        continue
                except OSError:
                    continue
                h = file_entropy(path)
                if h is not None and h >= entropy_min:
                    if not self.dry_run:
                        try:
                            shutil.move(path, os.path.join(self.qdir, f"{int(time.time()*1000)}_{f}"))
                        except OSError:
                            continue
                    moved += 1
        return moved

    def restrict(self):
        """Remove write permission from the watched tree (no effect for root; use ACLs/icacls in production)."""
        if self.dry_run:
            return
        for root, dirs, files in os.walk(self.watch):
            for n in dirs + files:
                try:
                    p = os.path.join(root, n)
                    os.chmod(p, os.stat(p).st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
                except OSError:
                    pass
