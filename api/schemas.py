from datetime import datetime

from pydantic import BaseModel, ConfigDict


class FlowSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: int


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    attack_type: str
    confidence: float | None
    severity: str
    status: str
    flow: FlowSummary


class FlowDetail(FlowSummary):
    features: dict[str, float]


class HostHistory(BaseModel):
    ip: str
    total_flows: int
    alert_counts: dict[str, int]
    recent_flows: list[FlowSummary]
