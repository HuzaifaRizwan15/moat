from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).parent.parent
DATA = ROOT / "data_prep" / "processed"
MODEL = ROOT / "pipeline" / "artifacts" / "detector.joblib"

# Who and when: the model should learn how traffic behaves, not memorise these
META = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Timestamp",
    "Label",
]


def main() -> None:
    df = pd.read_csv(DATA / "flows.csv.gz", low_memory=False)
    train, test = train_test_split(
        df, test_size=0.3, stratify=df["Label"], random_state=42
    )

    features = [c for c in df.columns if c not in META]
    X_train, X_test = train[features], test[features]

    classifier = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )
    classifier.fit(X_train, train["Label"])

    normal = X_train[train["Label"] == "BENIGN"]
    anomaly = IsolationForest(n_estimators=100, n_jobs=-1, random_state=42).fit(normal)
    # Higher score = more unusual. Only the top 1% of normal traffic crosses this
    threshold = float(np.quantile(-anomaly.score_samples(normal), 0.99))

    predicted = classifier.predict(X_test)
    print(classification_report(test["Label"], predicted, zero_division=0))

    is_attack = test["Label"] != "BENIGN"
    unusual = -anomaly.score_samples(X_test) > threshold
    for name, alert in [
        ("Classifier only", predicted != "BENIGN"),
        ("Both models", (predicted != "BENIGN") | unusual),
    ]:
        print(
            f"{name}: precision {precision_score(is_attack, alert):.3f}, "
            f"recall {recall_score(is_attack, alert):.3f}"
        )

    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump(
        {
            "classifier": classifier,
            "anomaly": anomaly,
            "threshold": threshold,
            "features": features,
        },
        MODEL,
        compress=3,
    )
    test.sort_values("Timestamp").to_csv(DATA / "test.csv.gz", index=False)
    print(f"Model saved: {MODEL.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
