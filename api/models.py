from datetime import datetime

from sqlalchemy import JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api.database import Base


class Flow(Base):
    __tablename__ = "flows"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime]
    source_ip: Mapped[str] = mapped_column(index=True)
    source_port: Mapped[int]
    destination_ip: Mapped[str] = mapped_column(index=True)
    destination_port: Mapped[int]
    protocol: Mapped[int]
    features: Mapped[dict] = mapped_column(JSON)
    true_label: Mapped[str]  # for evaluation only, never shown to the agent


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    flow_id: Mapped[int] = mapped_column(ForeignKey("flows.id"))
    attack_type: Mapped[str]
    confidence: Mapped[float | None]
    severity: Mapped[str]
    status: Mapped[str] = mapped_column(default="open")
    flow: Mapped[Flow] = relationship()
