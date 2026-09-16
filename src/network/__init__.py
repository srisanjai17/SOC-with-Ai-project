"""Real-time network monitoring, AI classification, and automated response.

Self-Defending SOC: capture -> classify -> respond in a continuous autonomous loop.
"""
from src.network.packet_engine import packet_engine, PacketEvent
from src.network.response_engine import response_engine
from src.network.self_defense import self_defense, SelfDefenseLoop, DefenseMode
from src.network.heatmap import threat_heatmap, ThreatHeatmap
from src.network.forensics import network_forensics, NetworkForensics
from src.network.pipeline import attack_pipeline, AttackPipeline
from src.network.simulator import attack_simulator, AttackSimulator
from src.network.log_parser import log_parser, NetworkLogParser, LogFormat
from src.network.behavior_analyzer import behavior_analyzer, NetworkBehaviorAnalyzer
from src.network.phishing_detector import PhishingDetector, URLAnalysis, Verdict
from src.network.live_capture import live_capture, LivePacketCapture, CaptureMode
from src.network.inline_sensor import InlineSensor, SensorMode, SensorConfig, PacketAction
from src.network.threat_intel import ThreatIntelFeed, FeedSource, IoCType, ThreatLevel
from src.network.incident_responder import IncidentResponder, IncidentSeverity, IncidentStatus, ContainmentAction
from src.network.kill_chain import KillChainSimulator, KillChainCampaign, KillChainStage
from src.network.network_monitor import (
    NetworkDiscoveryEngine, NetworkDevice, NetworkAlert,
    DeviceActivity, DeviceStatus, DeviceType, AlertSeverity,
)
from src.network.watchdog import NetworkWatchdog, WatchdogMode, DeviceState
from src.network.sensor import NetworkSensor, SensorMode, NetworkFlow
from src.network.firewall import FirewallEngine, FirewallAction
from src.network.file_scanner import FileScanner, FileVerdict, MalwareType
from src.network.behavior import BehaviorAnalyzer, BehaviorType, Severity
from src.network.lateral_movement import LateralMovementDetector, lateral_detector, MovementPattern, MovementAlert
from src.network.interface_detector import InterfaceDetector, NetworkInterface, interface_detector
from src.network.rate_limiter import CaptureRateLimiter, RateLimitConfig, RateLimitStats, capture_rate_limiter

__all__ = [
    "packet_engine", "response_engine", "PacketEvent",
    "self_defense", "SelfDefenseLoop", "DefenseMode",
    "threat_heatmap", "ThreatHeatmap",
    "network_forensics", "NetworkForensics",
    "attack_pipeline", "AttackPipeline",
    "PhishingDetector", "URLAnalysis", "Verdict",
    "attack_simulator", "AttackSimulator",
    "log_parser", "NetworkLogParser", "LogFormat",
    "phishing_detector", "PhishingDetector",
    "behavior_analyzer", "NetworkBehaviorAnalyzer",
    "live_capture", "LivePacketCapture", "CaptureMode",
    "InlineSensor", "SensorMode", "SensorConfig", "PacketAction",
    "ThreatIntelFeed", "FeedSource", "IoCType", "ThreatLevel",
    "IncidentResponder", "IncidentSeverity", "IncidentStatus", "ContainmentAction",
    "KillChainSimulator", "KillChainCampaign", "KillChainStage",
    "NetworkWatchdog", "WatchdogMode", "DeviceState",
    "NetworkSensor", "SensorMode", "NetworkFlow",
    "FirewallEngine", "FirewallAction",
    "InterfaceDetector", "NetworkInterface", "interface_detector",
    "CaptureRateLimiter", "RateLimitConfig", "RateLimitStats", "capture_rate_limiter",
]
