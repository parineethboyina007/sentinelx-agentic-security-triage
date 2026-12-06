from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityAlert(Base):
    """Alert METADATA only. The raw email body is never persisted - only its hash and length."""
    __tablename__ = "security_alerts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    alert_name: Mapped[str] = mapped_column(String(200))
    sender_redacted: Mapped[str] = mapped_column(String(320))
    sender_domain: Mapped[str] = mapped_column(String(255), index=True)
    recipient_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str] = mapped_column(String(300), default="")
    body_sha256: Mapped[str] = mapped_column(String(64))
    body_length: Mapped[int] = mapped_column(Integer, default=0)
    urls_defanged: Mapped[list] = mapped_column(JSON, default=list)
    attachments: Mapped[list] = mapped_column(JSON, default=list)
    authentication: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_synthetic_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    investigations = relationship("Investigation", back_populates="alert", cascade="all, delete-orphan")
