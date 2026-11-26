"""API data models (request validation and response documentation)."""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from minisiem.timeutil import TS_FORMAT

EventType = Literal["login_success", "login_failure", "account_lockout", "account_created",
                    "account_deleted", "group_member_added", "audit_log_cleared"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]


class EventIn(BaseModel):
    """A normalized security event, as sent by an agent."""
    model_config = ConfigDict(extra="forbid")

    timestamp: str = Field(examples=["2026-11-25T14:03:27Z"],
                           description="UTC time, format YYYY-MM-DDTHH:MM:SSZ")
    host: str = Field(min_length=1, max_length=255)
    os: str = Field(min_length=1, max_length=32)
    event_type: EventType
    user: Optional[str] = Field(default=None, max_length=255)
    src_ip: Optional[str] = Field(default=None, max_length=64)
    logon_type: Optional[int] = Field(default=None, ge=0, le=20)
    reason: Optional[str] = Field(default=None, max_length=64)
    raw_id: Optional[int] = None
    subject_user: Optional[str] = Field(default=None, max_length=255,
                                        description="Account that performed the action")
    target: Optional[str] = Field(default=None, max_length=255,
                                  description="Object acted on, e.g. a group name")
    user_sid: Optional[str] = Field(default=None, max_length=128)

    @field_validator("timestamp")
    @classmethod
    def check_timestamp(cls, value: str) -> str:
        try:
            datetime.strptime(value, TS_FORMAT)
        except ValueError as err:
            raise ValueError(f"timestamp must match {TS_FORMAT}") from err
        return value


class EventOut(EventIn):
    model_config = ConfigDict(extra="ignore")
    id: int
    received_at: Optional[str] = None


class IngestResult(BaseModel):
    received: int
    alerts_triggered: list[int]


class AlertOut(BaseModel):
    id: int
    rule: str
    severity: Severity
    status: AlertStatus
    host: str
    src_ip: Optional[str]
    user: Optional[str]
    first_seen: str
    last_seen: str
    count: int
    description: Optional[str]
    mitre: Optional[str]
    updated_at: Optional[str]
    assignee: Optional[str] = None
    note: Optional[str] = None


class AlertUpdate(BaseModel):
    """Fields to change; omitted fields are left as they are."""
    model_config = ConfigDict(extra="forbid")

    status: Optional[AlertStatus] = None
    assignee: Optional[str] = Field(default=None, max_length=100)
    note: Optional[str] = Field(default=None, max_length=2000)


class RuleOut(BaseModel):
    name: str
    severity: Severity
    mitre: str
    summary: str


class Stats(BaseModel):
    events_total: int
    events_last_24h: int
    failures_last_24h: int
    hosts: int
    alerts_open: int
    alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
