from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import case, select
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import Alert
from api.schemas import AlertOut

app = FastAPI(title="Moat Detector API", version="0.1.0")


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/docs")


@app.get("/health")
def health():
    """Check that the API is running."""
    return {"status": "ok", "service": "moat-detector"}


@app.get("/alerts", response_model=list[AlertOut])
def list_alerts(limit: int = 20, db: Session = Depends(get_db)):
    """List open alerts, most severe first."""
    rank = case({"high": 0, "medium": 1, "low": 2}, value=Alert.severity)
    query = select(Alert).where(Alert.status == "open").order_by(rank, Alert.id)
    return db.scalars(query.limit(limit)).all()


@app.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    """Get one alert and the traffic flow that caused it."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert
