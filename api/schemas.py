from datetime import datetime

from pydantic import BaseModel, ConfigDict

from typing import Literal

from pydantic import Field, IPvAnyAddress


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


class FeedbackIn(BaseModel):
    decision: Literal["confirm", "reject"]
    note: str | None = Field(default=None, max_length=500)


class BlockIn(BaseModel):
    ip: IPvAnyAddress
    reason: str = Field(min_length=3, max_length=500)
    confirm: bool = False


class RetrainIn(BaseModel):
    confirm: bool = False
