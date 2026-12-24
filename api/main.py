from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import Alert, Flow
from api.schemas import AlertOut, FlowDetail, HostHistory

from api.actions import router

app = FastAPI(title="Moat Detector API", version="0.1.0")
app.include_router(router)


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


@app.get("/flows/{flow_id}", response_model=FlowDetail)
def get_flow(flow_id: int, db: Session = Depends(get_db)):
    """Get all measurements for one network flow."""
    flow = db.get(Flow, flow_id)
    if flow is None:
        raise HTTPException(status_code=404, detail="Flow not found")
    return flow


@app.get("/hosts/{ip}/history", response_model=HostHistory)
def host_history(ip: str, limit: int = 20, db: Session = Depends(get_db)):
    """Summarise the traffic and alerts involving one IP address."""
    involved = or_(Flow.source_ip == ip, Flow.destination_ip == ip)
    total = db.scalar(select(func.count()).select_from(Flow).where(involved))
    if not total:
        raise HTTPException(status_code=404, detail="Host not found")

    counts = db.execute(
        select(Alert.attack_type, func.count())
        .join(Alert.flow)
        .where(involved)
        .group_by(Alert.attack_type)
    ).all()
    recent = db.scalars(
        select(Flow).where(involved).order_by(Flow.timestamp.desc()).limit(limit)
    ).all()

    return {
        "ip": ip,
        "total_flows": total,
        "alert_counts": {name: number for name, number in counts},
        "recent_flows": recent,
    }
