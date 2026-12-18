"""Train and evaluate the offline educational phishing URL classifier."""

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.data import load_examples
from src.features import feature_frame

MODEL_PATH = PROJECT_ROOT / "models" / "phishing_url_model.joblib"
METRICS_PATH = PROJECT_ROOT / "reports" / "model_metrics.csv"
SUMMARY_PATH = PROJECT_ROOT / "reports" / "training_summary.json"


def main():
    data = load_examples()
    if not {"url", "label"}.issubset(data.columns):
        raise ValueError("Dataset must include 'url' and 'label' columns.")
    data = data.dropna(subset=["url", "label"]).drop_duplicates("url")
    data["label"] = pd.to_numeric(data["label"], errors="raise").astype(int)
    if set(data.label.unique()) != {0, 1} or data.label.value_counts().min() < 2:
        raise ValueError("Training data must have at least two examples for labels 0 (legitimate) and 1 (phishing).")
    x = feature_frame(data.url)
    y = data.label
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, random_state=42, stratify=y
    )
    candidates = {
        "Random Forest": RandomForestClassifier(n_estimators=400, min_samples_leaf=1, class_weight="balanced", random_state=42),
        "Extra Trees": ExtraTreesClassifier(n_estimators=400, min_samples_leaf=1, class_weight="balanced", random_state=42),
    }
    rows, fitted = [], {}
    for name, model in candidates.items():
        model.fit(x_train, y_train)
        pred = model.predict(x_test)
        prob = model.predict_proba(x_test)[:, 1]
        rows.append({"model": name, "accuracy": accuracy_score(y_test, pred),
                     "precision": precision_score(y_test, pred, zero_division=0),
                     "recall": recall_score(y_test, pred, zero_division=0),
                     "f1_score": f1_score(y_test, pred, zero_division=0),
                     "roc_auc": roc_auc_score(y_test, prob)})
        fitted[name] = model
    metrics = pd.DataFrame(rows).sort_values("f1_score", ascending=False)
    best_name = metrics.iloc[0].model
    best = fitted[best_name]
    best.fit(x, y)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best, MODEL_PATH)
    metrics.to_csv(METRICS_PATH, index=False)
    SUMMARY_PATH.write_text(json.dumps({"model": best_name, "examples": len(data),
        "phishing_examples": int(y.sum()), "legitimate_examples": int((y == 0).sum()),
        "dataset_note": "Bundled examples are illustrative, small, and not representative.",
        "features": list(x.columns)}, indent=2), encoding="utf-8")
    print("Held-out metrics (small illustrative dataset; not a deployment benchmark):")
    print(metrics.round(3).to_string(index=False))
    print(f"\nSaved model: {MODEL_PATH}\nSaved metrics: {METRICS_PATH}")


if __name__ == "__main__":
    main()
