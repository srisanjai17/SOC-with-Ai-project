"""SIEM / SOAR Integration Layer — adapters for external platforms."""

from .base import SIEMAdapter
from .splunk import SplunkAdapter
from .elk import ELKAdapter
from .xsoar import CortexXSOARAdapter
from .config_manager import AdapterConfigManager

__all__ = [
    "SIEMAdapter",
    "SplunkAdapter",
    "ELKAdapter",
    "CortexXSOARAdapter",
    "AdapterConfigManager",
]
