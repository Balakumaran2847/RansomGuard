# Evaluation of the AI-Powered Ransomware Guard

All numbers below were produced by `evaluate.py` and `eval_response.py` (raw CSVs in `results/`).
Ransomware is **simulated** (sandbox-confined behavioural simulators); real-sample validation is a
separate protocol (`docs/REAL_SAMPLE_PROTOCOL.md`) and RanSMAP evaluation is `docs/EXTERNAL_DATASET.md`.

## 1. Experimental design
| Set | Content | Used for |
|---|---|---|
| Training (491 windows) | Original simulator: rename-style and in-place encryption (fast/medium/slow) + light benign activity | Model A ("original") |
| Unseen test (603 windows) | 7 attack styles never used in training: copy-and-delete, partial/intermittent encryption, XOR-stream cipher, base64 *evasion* (entropy ~6), low-and-slow. 7 heavy benign workloads: bulk zip, media saves, backup, mass rename, compile/install, log rotation, cloud-sync | Generalisation + false positives |
| Leave-one-scenario-out | Train on everything except the tested scenario | Model B (honest after-hardening estimate) |
Window = 1 second. Run-level detection = at least one alert during the run.

## 2. Results on unseen scenarios (RandomForest)
| Model | Precision | Recall | F1 | False-positive rate (windows) |
|---|---|---|---|---|
| A: original training only | 1.000 | 0.808 | 0.894 | 0.000 |
| B: leave-one-scenario-out | 0.932 | 0.944 | 0.938 | 0.127 |
Decision Tree: A = P 0.927 / R 0.874 / FPR 0.127; B = P 0.932 / R 0.944 / FPR 0.127.

Run level (B): **6 of 7 unseen attack styles detected; 6 of 7 heavy benign workloads raised no alert.**
Run level (A): only 2 of 7 unseen attacks detected -> a model trained on a single attack style does not
generalise; training diversity (and the conversion features below) is what fixes it.

Figures: `per_attack_recall.png`, `per_benign_fpr.png`, `roc.png`, `confusion_matrix.png`, `feature_importance.png`.

## 3. Live response (full pipeline, 9 attacks x 3 trials, 200 files each)
* Process terminated in **26/27 trials**, ~1.1 s after attack start (one monitoring window). The one miss was the sub-second `rename-fast` attack, which had already finished.
* Files damaged: about 35 of 200 on average with the guard vs 200 without (**82.4 % of files saved**).
* Slow / low-and-slow attacks: 2-5 files lost (97-99 % saved). Medium-speed attacks: ~18 files (91 %).
* **Fast attack (200 files in < 1 s): only 2 % saved** - it finishes inside one window.
Note: this live test uses the final model (trained on all data), so it measures response speed and
damage limitation, not generalisation (section 2 does that). Figure: `damage_comparison.png`.

## 4. What made the model better (design lessons)
0. **Portability.** The classifier uses only file-behaviour features (17). Machine metrics (CPU %, memory %,
   network connections, system-wide I/O) are logged and shown on the dashboard but never used to decide, because
   they differ between computers and would make the model fail anywhere except where it was trained.
1. Entropy alone fails: media saves and zip archives are high-entropy but legitimate.
2. **Conversion features** fixed most false positives: `entropy_jumps` (existing low-entropy files that
   became high-entropy), `new_high_entropy`, `replaced`, rolling 5-window history.
3. **`replace_ratio`** (bytes of new high-entropy files / bytes deleted) separates encrypt-and-delete (1.0)
   from compress-and-delete (0.2-0.8 for text).
4. Training on diverse attacks and hard negatives, with scenario-balanced weights.

## 5. Limitations (state these to the panel)
* Simulated ransomware only; not validated against live malware or RanSMAP yet.
* **Detection latency = 1 window**: sub-second encryption bursts cannot be stopped. Mitigation: 250 ms windows
  or event-count triggers (future work).
* **Compress-and-delete (log rotation) vs encrypt-copy-and-delete** are nearly indistinguishable; with
  that scenario held out the model flags it, and with `copydelete-medium` held out (only 4 comparable training
  windows) it is missed. More data would help; in production use a process allow-list for known archivers/backup tools.
* Training set is small (~1,100 windows, one machine); per-window metrics are noisy.
* The response step is process termination + quarantine; write-restriction is weak on Windows (needs ACLs).
* Monitoring uses user-space polling; a production system would use a kernel minifilter driver.
