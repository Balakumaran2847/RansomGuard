"""Module 2 - train Random Forest + Decision Tree and compare them."""
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from sklearn.tree import DecisionTreeClassifier

from guard.features import FEATURES, add_context

import glob
d = pd.concat([pd.read_csv(f).assign(src=f) for f in sorted(glob.glob("data/dataset_*.csv"))], ignore_index=True)
# windows with no file activity carry no ransomware evidence -> label them normal
quiet = (d["write_ops"] + d["files_renamed"] + d["files_deleted"]) == 0
print(f"Relabelled {int(((d.label == 1) & quiet).sum())} quiet 'ransomware' windows as normal")
d.loc[quiet, "label"] = 0
d["run"] = ((d["scenario"] != d["scenario"].shift()) | (d["src"] != d["src"].shift())).cumsum()
d = add_context(d)
# group by run so windows from the same run never leak across train/test
d["run"] = ((d["scenario"] != d["scenario"].shift()) | (d["src"] != d["src"].shift())).cumsum()
X, y = d[FEATURES], d["label"]
tr, te = next(GroupShuffleSplit(test_size=0.3, random_state=7).split(X, y, d["run"]))

models = {
    "RandomForest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=7),
    "DecisionTree": DecisionTreeClassifier(max_depth=6, class_weight="balanced", random_state=7),
}
for name, m in models.items():
    m.fit(X.iloc[tr], y.iloc[tr])
    pred = m.predict(X.iloc[te])
    print(f"\n=== {name} ===")
    print(confusion_matrix(y.iloc[te], pred))
    print(classification_report(y.iloc[te], pred, target_names=["normal", "ransomware"], digits=3))

# per-scenario recall on the held-out runs
te_df = d.iloc[te].copy()
te_df["pred"] = models["RandomForest"].predict(X.iloc[te])
print("\nRF held-out accuracy by scenario:\n", te_df.assign(ok=te_df.pred == te_df.label).groupby("scenario")["ok"].mean().round(3))

rf = models["RandomForest"]
imp = pd.Series(rf.feature_importances_, FEATURES).sort_values(ascending=False)
print("Top features:\n", imp.head(6).round(3))
rf.fit(X, y)  # final model on all data
joblib.dump(rf, "models/rf.joblib")
joblib.dump(models["DecisionTree"].fit(X, y), "models/dt.joblib")
