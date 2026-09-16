"""Alert data model — the core unit the entire system operates on."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class AlertSource(str, Enum):
    SIEM = "siem"
    EDR = "edr"
    NDR = "ndr"
    IDS = "ids"
    FIREWALL = "firewall"
    CLOUD = "cloud"
    EMAIL = "email"
    THREAT_INTEL = "threat_intel"
    CUSTOM = "custom"


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertCategory(str, Enum):
    MALWARE = "malware"
    PHISHING = "phishing"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    CREDENTIAL_ACCESS = "credential_access"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    INITIAL_ACCESS = "initial_access"
    COMMAND_AND_CONTROL = "command_and_control"
    DEFENSE_EVASION = "defense_evasion"
    DISCOVERY = "discovery"
    COLLECTION = "collection"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    RECONNAISSANCE = "reconnaissance"
    SUPPLY_CHAIN = "supply_chain"
    INSIDER_THREAT = "insider_threat"
    DENIAL_OF_SERVICE = "denial_of_service"
    UNKNOWN = "unknown"


class AlertMetadata(BaseModel):
    """Supplementary context attached to an alert by its source."""

    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    user: Optional[str] = None
    hostname: Optional[str] = None
    domain: Optional[str] = None
    file_hash: Optional[str] = None
    url: Optional[str] = None
    email_subject: Optional[str] = None
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    raw_event: Optional[dict] = None


class Alert(BaseModel):
    """A single security alert ingested from any source."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str
    source: AlertSource
    severity: AlertSeverity
    category: AlertCategory = AlertCategory.UNKNOWN
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: AlertMetadata = Field(default_factory=AlertMetadata)

    # Optional enrichment fields (populated by the system)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    asset_criticality: float = Field(default=0.5, ge=0.0, le=1.0)
    threat_intel_match: bool = False
    is_known_true_positive: Optional[bool] = None
    tags: list[str] = Field(default_factory=list)

    model_config = ConfigDict(use_enum_values=True)
