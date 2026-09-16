"""Triage result models — output of the AI prioritization pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class TriageAction(str, Enum):
    """Action recommended by the triage system."""
    ESCALATE = "escalate"
    INVESTIGATE = "investigate"
    MONITOR = "monitor"
    SUPPRESS = "suppress"
    AUTO_CLOSE = "auto_close"


class PriorityScore(BaseModel):
    """Breakdown of how the final priority was computed."""
    threat_score: float = Field(ge=0.0, le=1.0, description="Intrinsic threat severity")
    asset_score: float = Field(ge=0.0, le=1.0, description="Value of affected asset")
    confidence_score: float = Field(ge=0.0, le=1.0, description="Alert reliability/confidence")
    correlation_score: float = Field(ge=0.0, le=1.0, description="Related-alert boost")
    temporal_score: float = Field(ge=0.0, le=1.0, description="Recency and burst factor")
    composite: float = Field(ge=0.0, le=10.0, description="Final weighted composite (0-10)")

    model_config = ConfigDict(use_enum_values=True)


class AlertExplanation(BaseModel):
    """Natural-language explanation for why an alert was prioritized this way."""
    summary: str = Field(description="One-line human-readable summary")
    reasoning: str = Field(description="Paragraph explaining the scoring rationale")
    recommended_actions: list[str] = Field(
        default_factory=list,
        description="Specific next steps for the analyst",
    )
    mitre_mapping: Optional[str] = Field(
        default=None,
        description="MITRE ATT&CK technique mapping if applicable",
    )
    similar_historical: list[str] = Field(
        default_factory=list,
        description="IDs of historically similar alerts",
    )
    shap_attributions: Optional[dict] = Field(
        default=None,
        description="SHAP-style feature attributions for explainability",
    )


class CorrelatedGroup(BaseModel):
    """A cluster of related alerts treated as a single incident."""
    group_id: str
    alert_ids: list[str]
    theme: str = Field(description="Brief label for the attack pattern")
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    highest_priority: float = Field(default=0.0, ge=0.0, le=10.0)
    alert_count: int = 0


class TriageResult(BaseModel):
    """Complete triage output for a single alert."""
    alert_id: str
    priority: PriorityScore
    action: TriageAction
    explanation: AlertExplanation
    group_id: Optional[str] = Field(
        default=None,
        description="Correlated group this alert belongs to",
    )
    triaged_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = ConfigDict(use_enum_values=True)
