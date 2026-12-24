"""Load sample traffic and create alerts. Running it again resets the data."""

from pathlib import Path

import joblib
import pandas as pd
from sqlalchemy.orm import Session

from api.database import Base, engine
from api.models import Alert, Flow

ROOT = Path(__file__).parent.parent


def main() -> None:
    model = joblib.load(ROOT / "pipeline" / "artifacts" / "detector.joblib")
    df = pd.read_csv(
        ROOT / "data_prep" / "processed" / "test.csv.gz",
        parse_dates=["Timestamp"],
        low_memory=False,
    )
    df = df.sample(3000, random_state=42).sort_values("Timestamp")
    X = df[model["features"]]

    labels = model["classifier"].predict(X)
    confidences = model["classifier"].predict_proba(X).max(axis=1)
    unusual = -model["anomaly"].score_samples(X) > model["threshold"]

    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)

    count = 0
    with Session(engine) as db:
        rows = zip(
            df.to_dict("records"), X.to_dict("records"), labels, confidences, unusual
        )
        for row, features, label, confidence, odd in rows:
            flow = Flow(
                timestamp=row["Timestamp"].to_pydatetime(),
                source_ip=row["Source IP"],
                source_port=int(row["Source Port"]),
                destination_ip=row["Destination IP"],
                destination_port=int(row["Destination Port"]),
                protocol=int(row["Protocol"]),
                features=features,
                true_label=row["Label"],
            )
            db.add(flow)

            if label != "BENIGN":
                severity = "high" if confidence >= 0.8 else "medium"
                db.add(
                    Alert(
                        flow=flow,
                        attack_type=str(label),
                        confidence=float(confidence),
                        severity=severity,
                    )
                )
                count += 1
            elif odd:
                db.add(
                    Alert(
                        flow=flow,
                        attack_type="Unusual traffic",
                        confidence=None,
                        severity="low",
                    )
                )
                count += 1
        db.commit()
    print(f"Saved {len(df)} flows and {count} alerts")


if __name__ == "__main__":
    main()
