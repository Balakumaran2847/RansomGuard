"""Evaluation chapter: generalisation to unseen attacks + false positives on heavy benign work.

Protocol
  A) "Original" model   : trained ONLY on the original simulator data -> tested on
                          7 unseen attack styles and 7 heavy benign workloads (never seen).
  B) "Leave-one-out"    : for each held-out scenario, train on everything else (incl. the other
                          eval scenarios) and test on that scenario. Honest estimate after hardening.
  C) Final model        : trained on all data, saved to models/ for the live system.
"""
import glob

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, auc, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_curve)
from sklearn.tree import DecisionTreeClassifier

from guard.features import FEATURES, add_context

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

THR = 0.5


def load(pattern, tag):
    parts = []
    for f in sorted(glob.glob(pattern)):
        d = pd.read_csv(f)
        d["src"] = tag
        d["run"] = f + ((d["scenario"] != d["scenario"].shift()).cumsum()).astype(str)
        parts.append(d)
    d = pd.concat(parts, ignore_index=True)
    d = add_context(d)
    quiet = (d["write_ops"] + d["files_renamed"] + d["files_deleted"]) == 0
    d.loc[quiet, "label"] = 0          # no file activity = no evidence
    d["quiet"] = quiet
    return d


def fit(kind, df):
    """Fit with each scenario weighted ~equally so short attacks (e.g. 1-second 'fast' ones) are not drowned out."""
    w = 1.0 / df.groupby("scenario")["scenario"].transform("size") ** 0.7
    return mk(kind).fit(df[FEATURES], df["label"], sample_weight=w / w.mean())


def mk(kind):
    if kind == "rf":
        return RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=7)
    return DecisionTreeClassifier(max_depth=6, class_weight="balanced", random_state=7)


def run_level(df, pred):
    """Run counts as detected if at least one window raised an alert; also windows-to-detect."""
    out = {}
    for run, g in df.assign(pred=pred).groupby("run", sort=False):
        active = g[~g["quiet"]]
        hit = np.where(active["pred"].values == 1)[0]
        out[run] = (g["scenario"].iloc[0], bool(len(hit)), int(hit[0]) + 1 if len(hit) else None)
    return out


train = load("data/dataset_*.csv", "train")
test = load("data/eval_*.csv", "eval")
test_att = test[test.scenario.str.startswith("attack")]
print(f"train windows {len(train)}, unseen-test windows {len(test)}")

rows, probs = [], {"y": [], "p_orig": [], "p_loo": []}

# ---------------- A) original model on unseen data ----------------
Xtr, ytr = train[FEATURES], train["label"]
orig = {k: fit(k, train) for k in ("rf", "dt")}

# ---------------- B) leave-one-scenario-out ----------------
loo_pred = {k: pd.Series(0, index=test.index) for k in ("rf", "dt")}
for sc in sorted(test.scenario.unique()):
    mask = test.scenario == sc
    tr2 = pd.concat([train, test[~mask]])
    for k in ("rf", "dt"):
        m = fit(k, tr2)
        loo_pred[k].loc[mask] = m.predict(test.loc[mask, FEATURES])
        if k == "rf":
            probs["p_loo"] += list(m.predict_proba(test.loc[mask, FEATURES])[:, 1])
            probs["y"] += list(test.loc[mask, "label"])
            probs["p_orig"] += list(orig["rf"].predict_proba(test.loc[mask, FEATURES])[:, 1])

for model_name, getp in [("Original model (unseen)", lambda k: orig[k].predict(test[FEATURES])),
                         ("Leave-one-scenario-out", lambda k: loo_pred[k].values)]:
    for k in ("rf", "dt"):
        pred = getp(k)
        runs = run_level(test, pred)
        for sc in sorted(test.scenario.unique()):
            m = (test.scenario == sc) & (~test.quiet)
            is_att = sc.startswith("attack")
            win_rate = float((pred[m.values] == 1).mean()) if m.sum() else float("nan")
            r = [v for v in runs.values() if v[0] == sc]
            run_rate = np.mean([v[1] for v in r])
            ttd = [v[2] for v in r if v[2]]
            rows.append({"model": model_name, "algo": {"rf": "RandomForest", "dt": "DecisionTree"}[k],
                         "scenario": sc, "type": "attack" if is_att else "benign",
                         "window_alert_rate": round(win_rate, 3),
                         "runs_detected_or_flagged": round(run_rate, 3),
                         "median_windows_to_detect": float(np.median(ttd)) if ttd else None,
                         "n_active_windows": int(m.sum()), "n_runs": len(r)})
res = pd.DataFrame(rows)
res.to_csv("results/per_scenario.csv", index=False)

# overall metrics
summ = []
for model_name, getp in [("Original model (unseen)", lambda k: orig[k].predict(test[FEATURES])),
                         ("Leave-one-scenario-out", lambda k: loo_pred[k].values)]:
    for k in ("rf", "dt"):
        pred = getp(k)
        y = test["label"].values
        summ.append({"model": model_name, "algo": "RandomForest" if k == "rf" else "DecisionTree",
                     "precision": round(precision_score(y, pred), 3), "recall": round(recall_score(y, pred), 3),
                     "f1": round(f1_score(y, pred), 3),
                     "false_positive_rate": round(((pred == 1) & (y == 0)).sum() / max((y == 0).sum(), 1), 4)})
summ = pd.DataFrame(summ)
summ.to_csv("results/summary.csv", index=False)
print(summ.to_string(index=False))
print()
print(res[res.algo == "RandomForest"].pivot(index="scenario", columns="model",
                                              values="runs_detected_or_flagged").to_string())

# ---------------- charts ----------------
rf_orig = res[(res.algo == "RandomForest") & (res.model.str.startswith("Original"))].set_index("scenario")
rf_loo = res[(res.algo == "RandomForest") & (res.model.str.startswith("Leave"))].set_index("scenario")
for typ, title, fn, ylabel in [("attack", "Detection rate on UNSEEN attack styles (RandomForest)", "per_attack_recall.png",
                                "Fraction of active windows flagged"),
                               ("benign", "False-positive rate on heavy benign workloads (RandomForest)", "per_benign_fpr.png",
                                "Fraction of active windows flagged")]:
    a, b = rf_orig[rf_orig.type == typ], rf_loo[rf_loo.type == typ]
    x = np.arange(len(a))
    fig, ax = plt.subplots(figsize=(9, 4.6))
    ax.bar(x - 0.2, a.window_alert_rate, 0.4, label="Trained on original data only", color="#c0504d")
    ax.bar(x + 0.2, b.reindex(a.index).window_alert_rate, 0.4, label="After adding other scenarios (leave-one-out)", color="#4f81bd")
    ax.set_xticks(x)
    ax.set_xticklabels([s.split("-", 1)[1] for s in a.index], rotation=30, ha="right")
    ax.set_ylim(0, 1.05)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    fig.savefig(f"results/{fn}", dpi=160)
    plt.close(fig)

y = np.array(probs["y"])
roc_rows = []
fig, ax = plt.subplots(figsize=(5.2, 4.8))
for key, lab, col in [("p_orig", "Original model", "#c0504d"), ("p_loo", "Leave-one-scenario-out", "#4f81bd")]:
    fpr, tpr, _ = roc_curve(y, probs[key])
    roc_rows.append(pd.DataFrame({"model": lab, "fpr": fpr, "tpr": tpr, "auc": auc(fpr, tpr)}))
    ax.plot(fpr, tpr, label=f"{lab} (AUC={auc(fpr, tpr):.3f})", color=col)
ax.plot([0, 1], [0, 1], "k--", lw=0.8)
ax.set_xlabel("False positive rate")
ax.set_ylabel("True positive rate")
ax.set_title("ROC on unseen scenarios")
ax.legend(loc="lower right")
fig.tight_layout()
fig.savefig("results/roc.png", dpi=160)
plt.close(fig)

pd.concat(roc_rows).to_csv("results/roc_points.csv", index=False)
cm_rows = []
for name, pred in [("Original model", orig["rf"].predict(test[FEATURES])), ("Leave-one-scenario-out", loo_pred["rf"].values)]:
    tn, fp, fn, tp = confusion_matrix(test["label"], pred).ravel()
    cm_rows.append({"model": name, "tn": tn, "fp": fp, "fn": fn, "tp": tp})
pd.DataFrame(cm_rows).to_csv("results/confusion.csv", index=False)
fig, axes = plt.subplots(1, 2, figsize=(9, 4))
for ax, (name, pred) in zip(axes, [("Original model", orig["rf"].predict(test[FEATURES])),
                                    ("Leave-one-scenario-out", loo_pred["rf"].values)]):
    ConfusionMatrixDisplay(confusion_matrix(test["label"], pred), display_labels=["normal", "ransomware"]).plot(
        ax=ax, colorbar=False, cmap="Blues")
    ax.set_title(name)
fig.suptitle("Confusion matrix on unseen scenarios (RandomForest)")
fig.tight_layout()
fig.savefig("results/confusion_matrix.png", dpi=160)
plt.close(fig)

# feature importance of final model + save final models
allx = pd.concat([train, test])
final_rf = fit("rf", allx)
final_dt = fit("dt", allx)
joblib.dump(final_rf, "models/rf.joblib")
joblib.dump(final_dt, "models/dt.joblib")
imp = pd.Series(final_rf.feature_importances_, FEATURES).sort_values()
fig, ax = plt.subplots(figsize=(7, 5))
imp.plot.barh(ax=ax, color="#4f81bd")
ax.set_title("Feature importance (final RandomForest)")
fig.tight_layout()
fig.savefig("results/feature_importance.png", dpi=160)
print("saved charts + final models")
