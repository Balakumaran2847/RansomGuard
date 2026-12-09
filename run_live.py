
"""
Full pipeline: monitor -> detect -> alert -> respond -> log.

Usage:
    python run_live.py <dir> [seconds] [--dry-run]

Example:
    python run_live.py sandbox_live 30 --dry-run
"""

import sys
import time
import traceback

import psutil

from guard import alerts
from guard.detector import Detector
from guard.monitor import ActivityMonitor
from guard.response import Responder


def main():
    # Validate command-line arguments
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    dry = "--dry-run" in sys.argv

    if not args:
        print(
            "Usage: python run_live.py <dir> [seconds] [--dry-run]"
        )
        return 1

    watch = args[0]

    try:
        secs = int(args[1]) if len(args) > 1 else 20
        if secs <= 0:
            raise ValueError
    except ValueError:
        print("[ERROR] Duration must be a positive integer.")
        return 1

    # Initialize components
    mon = None

    try:
        print(f"[START] Monitoring folder: {watch}")
        print(f"[START] Duration: {secs} seconds")
        print(f"[START] Dry-run mode: {dry}")

        det = Detector()
        mon = ActivityMonitor(watch).start()
        resp = Responder(watch, dry_run=dry)
        db = alerts.conn()

        end = time.time() + secs
        cooldown_until = 0

        print("[READY] RansomGuard monitoring started.\n")

        while time.time() < end:
            t_start = time.time()

            try:
                # Collect system and file activity
                feats, meta = mon.sample()

                # Run ML detection
                t_detect0 = time.time()
                r = det.predict(feats)
                detect_ms = (time.time() - t_detect0) * 1000

                # Record monitoring window
                alerts.log_window(db, feats, r, meta)

                tag = "ALERT" if r["ransomware"] else "ok   "

                print(
                    f"[{tag}] "
                    f"conf={r['confidence']:.2f} "
                    f"sev={r['severity']:<6} "
                    f"pid={meta['top_writer_pid']} "
                    f"mod={feats['files_modified']} "
                    f"ren={feats['files_renamed']} "
                    f"H={feats['avg_entropy']:.2f}",
                    flush=True
                )

                # Automated response for medium/high severity
                if (
                    r["ransomware"]
                    and r["severity"] in ("MEDIUM", "HIGH")
                    and time.time() > cooldown_until
                ):
                    t0 = time.time()

                    try:
                        pid = resp.find_suspect(
                            meta["top_writer_pids"]
                        )

                        name, cmd = resp.describe(pid)
                        action = resp.terminate(pid)

                        n_q = resp.quarantine(
                            since_ts=t_start - 2
                        )

                        resp.restrict()

                        resp_ms = (time.time() - t0) * 1000

                        alerts.log_alert(
                            db,
                            confidence=r["confidence"],
                            severity=r["severity"],
                            pid=pid,
                            process=name,
                            cmdline=cmd,
                            action=action,
                            quarantined=n_q,
                            detect_ms=detect_ms,
                            response_ms=resp_ms
                        )

                        print(
                            f"   >> RESPONSE "
                            f"pid={pid} ({name}) "
                            f"action={action} "
                            f"quarantined={n_q} "
                            f"detect={detect_ms:.1f}ms "
                            f"response={resp_ms:.0f}ms",
                            flush=True
                        )

                    except (
                        psutil.NoSuchProcess,
                        psutil.AccessDenied,
                        psutil.ZombieProcess
                    ) as e:
                        print(
                            f"[WARNING] Process changed or inaccessible "
                            f"during response: {e}",
                            flush=True
                        )

                    except Exception as e:
                        print(
                            f"[RESPONSE ERROR] {type(e).__name__}: {e}",
                            flush=True
                        )

                    cooldown_until = time.time() + 3

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ) as e:
                print(
                    f"[WARNING] Process inspection skipped: {e}",
                    flush=True
                )
                time.sleep(0.2)
                continue

            except KeyboardInterrupt:
                raise

            except Exception as e:
                print(
                    f"[WARNING] Monitoring iteration failed: "
                    f"{type(e).__name__}: {e}",
                    flush=True
                )
                traceback.print_exc()
                time.sleep(0.5)

        print("\n[COMPLETE] Monitoring duration finished.")

    except KeyboardInterrupt:
        print("\n[STOP] Monitoring interrupted by user.")

    except Exception as e:
        print(
            f"\n[FATAL ERROR] {type(e).__name__}: {e}",
            flush=True
        )
        traceback.print_exc()
        return 1

    finally:
        if mon is not None:
            try:
                mon.stop()
                print("[STOP] Monitor resources released.")
            except Exception as e:
                print(f"[WARNING] Monitor cleanup failed: {e}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
