import os
import secrets
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import Alert, BlockedIP, Feedback, Setting
from api.schemas import BlockIn, FeedbackIn, RetrainIn

router = APIRouter()
MODEL_PATH = Path(__file__).parent.parent / "pipeline" / "artifacts" / "detector.joblib"


@lru_cache
def get_model():
    return joblib.load(MODEL_PATH)


def check_key(key: str | None) -> None:
    expected = os.getenv("ADMIN_API_KEY")
    if not expected or not secrets.compare_digest(key or "", expected):
        raise HTTPException(status_code=401, detail="Missing or wrong API key")


def current_threshold(db: Session) -> float:
    setting = db.get(Setting, "anomaly_threshold")
    return setting.value if setting else get_model()["threshold"]


@router.get("/model/status")
def model_status(db: Session = Depends(get_db)):
    """Show the current threshold and how many alerts are in each state."""
    counts = db.execute(select(Alert.status, func.count()).group_by(Alert.status)).all()
    return {
        "anomaly_threshold": current_threshold(db),
        "attack_types": len(get_model()["classifier"].classes_) - 1,
        "alerts": {status: number for status, number in counts},
    }


@router.post("/alerts/{alert_id}/feedback")
def submit_feedback(
    alert_id: int,
    body: FeedbackIn,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Record the analyst's decision on an alert."""
    check_key(x_api_key)
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "confirmed" if body.decision == "confirm" else "rejected"
    db.merge(Feedback(alert_id=alert_id, decision=body.decision, note=body.note))
    db.commit()
    return {"alert_id": alert_id, "status": alert.status}


@router.post("/model/retrain")
def retrain(
    body: RetrainIn,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Raise the unusual-traffic threshold using rejected alerts."""
    if body.confirm:
        check_key(x_api_key)

    unusual = db.scalars(
        select(Alert).where(Alert.attack_type == "Unusual traffic")
    ).all()
    old = new = current_threshold(db)
    dismiss = []

    if unusual:
        model = get_model()
        X = pd.DataFrame([a.flow.features for a in unusual])[model["features"]]
        scores = -model["anomaly"].score_samples(X)
        rejected = [s for a, s in zip(unusual, scores) if a.status == "rejected"]
        if rejected:
            new = max(old, float(np.median(rejected)))
            dismiss = [
                a for a, s in zip(unusual, scores) if a.status == "open" and s <= new
            ]

    result = {
        "applied": body.confirm,
        "old_threshold": old,
        "new_threshold": new,
        "alerts_dismissed": len(dismiss),
    }
    if body.confirm:
        for alert in dismiss:
            alert.status = "dismissed"
        db.merge(Setting(name="anomaly_threshold", value=new))
        db.commit()
    return result


@router.post("/blocklist")
def block_ip(
    body: BlockIn,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Preview or apply a simulated IP block."""
    ip = str(body.ip)
    if not body.confirm:
        return {"applied": False, "ip": ip, "reason": body.reason}
    check_key(x_api_key)
    db.merge(BlockedIP(ip=ip, reason=body.reason))
    db.commit()
    return {"applied": True, "ip": ip, "reason": body.reason}
