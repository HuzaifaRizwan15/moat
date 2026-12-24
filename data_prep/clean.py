from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).parent
RAW = HERE / "raw"
OUT = HERE / "processed" / "flows.csv.gz"

BENIGN_LIMIT = 100_000  # normal traffic rows to keep
ATTACK_LIMIT = 5_000  # rows to keep per attack type


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df.columns = df.columns.str.strip()
    df = df.drop(columns=["Fwd Header Length.1"], errors="ignore")
    df = df.replace([np.inf, -np.inf], np.nan).dropna().copy()
    if df.empty:
        return df
    df["Label"] = df["Label"].str.replace(r"[^\x20-\x7E]+", "-", regex=True)

    time = pd.to_datetime(df["Timestamp"], dayfirst=True, format="mixed")
    # The files use a 12-hour clock without AM/PM; capture ran in office hours
    df["Timestamp"] = time.where(time.dt.hour >= 8, time + pd.Timedelta(hours=12))
    return df


def main() -> None:
    rng = np.random.default_rng(42)  # same sample on every run
    sample = None

    for path in sorted(RAW.rglob("*.csv")):
        print("Reading", path.name)
        for chunk in pd.read_csv(
            path, chunksize=50_000, encoding="latin-1", low_memory=False
        ):
            chunk = clean(chunk)
            if chunk.empty:
                continue
            chunk["_r"] = rng.random(len(chunk))
            sample = pd.concat([sample, chunk]).sort_values("_r")
            position = sample.groupby("Label").cumcount()
            limit = np.where(sample["Label"] == "BENIGN", BENIGN_LIMIT, ATTACK_LIMIT)
            sample = sample[position < limit]

    if sample is None:
        raise SystemExit(f"No CSV files found in {RAW}")

    sample = sample.drop(columns="_r").sort_values("Timestamp")
    OUT.parent.mkdir(exist_ok=True)
    sample.to_csv(OUT, index=False)
    print(sample["Label"].value_counts())
    print(f"Saved {len(sample)} rows, {OUT.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
