"""Adapter Configuration Manager — runtime credential management for SIEM/SOAR adapters.

Allows SOC admins to configure, update, and test adapter connections
without restarting the server. Credentials are stored in-memory with
secret masking for safe API responses.

Supported adapters:
  - Splunk (HEC token, URL, index)
  - ELK / Elasticsearch (API key, URL, index prefix)
  - Cortex XSOAR (API key, URL, incident type)
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any, Optional

from src.integration.splunk import SplunkAdapter
from src.integration.elk import ELKAdapter
from src.integration.xsoar import CortexXSOARAdapter
from src.integration.base import SIEMAdapter
import logging
logger = logging.getLogger(__name__)


# Which fields are secrets (masked in API responses)
SECRET_FIELDS = {"hec_token", "api_key", "password", "secret", "token"}

# Default configs for each adapter
ADAPTER_DEFAULTS = {
    "splunk": {
        "adapter_type": "splunk",
        "display_name": "Splunk",
        "fields": {
            "splunk_url": {"value": "https://localhost:8088", "type": "url", "label": "Splunk URL", "required": True},
            "hec_token": {"value": "", "type": "secret", "label": "HEC Token", "required": True},
            "index": {"value": "security_alerts", "type": "text", "label": "Index", "required": False},
            "sourcetype": {"value": "ai_triage", "type": "text", "label": "Sourcetype", "required": False},
        },
    },
    "elk": {
        "adapter_type": "elk",
        "display_name": "ELK / Elasticsearch",
        "fields": {
            "elasticsearch_url": {"value": "http://localhost:9200", "type": "url", "label": "Elasticsearch URL", "required": True},
            "api_key": {"value": "", "type": "secret", "label": "API Key", "required": False},
            "index_prefix": {"value": "ai_triage", "type": "text", "label": "Index Prefix", "required": False},
        },
    },
    "xsoar": {
        "adapter_type": "xsoar",
        "display_name": "Cortex XSOAR",
        "fields": {
            "xsoar_url": {"value": "https://localhost:443", "type": "url", "label": "XSOAR URL", "required": True},
            "api_key": {"value": "", "type": "secret", "label": "API Key", "required": True},
            "incident_type": {"value": "AI Triage Alert", "type": "text", "label": "Incident Type", "required": False},
        },
    },
}


def _mask_secret(value: str) -> str:
    """Mask a secret value for safe display."""
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 6) + value[-3:]


class AdapterConfigManager:
    """Manages SIEM/SOAR adapter configurations at runtime.

    Supports:
    - Listing all adapter configs (secrets masked)
    - Updating individual adapter configs
    - Re-instantiating adapters with new credentials
    - Testing connections before saving
    - Connection history and last-test timestamps
    """

    def __init__(self):
        # Deep-copy defaults so mutations don't affect the class
        self._configs: dict[str, dict] = {}
        for name, template in ADAPTER_DEFAULTS.items():
            self._configs[name] = copy.deepcopy(template)

        # Runtime state per adapter
        self._adapters: dict[str, SIEMAdapter] = {}
        self._last_test: dict[str, dict] = {}  # adapter -> {timestamp, success, message}
        self._last_updated: dict[str, str] = {}  # adapter -> ISO timestamp
        self._history: list[dict] = []  # config change audit log

    def initialize_adapters(self) -> dict[str, SIEMAdapter]:
        """Create adapter instances from stored configs. Call once at startup."""
        self._adapters["splunk"] = SplunkAdapter(self._get_flat_config("splunk"))
        self._adapters["elk"] = ELKAdapter(self._get_flat_config("elk"))
        self._adapters["xsoar"] = CortexXSOARAdapter(self._get_flat_config("xsoar"))
        return self._adapters

    def get_adapter(self, name: str) -> Optional[SIEMAdapter]:
        """Get a live adapter instance."""
        return self._adapters.get(name)

    def get_all_configs(self, mask_secrets: bool = True) -> dict[str, dict]:
        """Get all adapter configs, optionally masking secrets."""
        result = {}
        for name, config in self._configs.items():
            result[name] = self._format_config(name, config, mask_secrets)
        return result

    def get_config(self, adapter_name: str, mask_secrets: bool = True) -> Optional[dict]:
        """Get a single adapter's config."""
        config = self._configs.get(adapter_name)
        if not config:
            return None
        return self._format_config(adapter_name, config, mask_secrets)

    def update_config(self, adapter_name: str, updates: dict[str, str]) -> dict:
        """Update an adapter's configuration fields.

        Only updates fields that are present in the updates dict.
        Returns a status dict with the updated config (secrets masked).
        """
        config = self._configs.get(adapter_name)
        if not config:
            return {"error": f"Unknown adapter: {adapter_name}"}

        fields = config["fields"]
        updated_fields = []

        for key, value in updates.items():
            if key in fields:
                old_value = fields[key]["value"]
                fields[key]["value"] = value
                updated_fields.append(key)

                # Log the change (mask secrets in log)
                self._history.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "adapter": adapter_name,
                    "field": key,
                    "old_value": _mask_secret(old_value) if key in SECRET_FIELDS else old_value,
                    "new_value": _mask_secret(value) if key in SECRET_FIELDS else value,
                })

        if updated_fields:
            self._last_updated[adapter_name] = datetime.now(timezone.utc).isoformat()

            # Re-instantiate the adapter with new config
            self._reinstantiate_adapter(adapter_name)

        return {
            "adapter": adapter_name,
            "updated_fields": updated_fields,
            "config": self._format_config(adapter_name, config, mask_secrets=True),
            "timestamp": self._last_updated.get(adapter_name),
        }

    def test_connection(self, adapter_name: str) -> dict:
        """Test an adapter's connection with its current config."""
        adapter = self._adapters.get(adapter_name)
        if not adapter:
            return {"error": f"Unknown adapter: {adapter_name}"}

        timestamp = datetime.now(timezone.utc).isoformat()
        try:
            success = adapter.connect()
            message = "Connected successfully" if success else "Connection failed (no credentials or unreachable)"
            result = {
                "adapter": adapter_name,
                "success": success,
                "message": message,
                "timestamp": timestamp,
                "config": self.get_config(adapter_name, mask_secrets=True),
            }
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            result = {
                "adapter": adapter_name,
                "success": False,
                "message": str(e),
                "timestamp": timestamp,
                "config": self.get_config(adapter_name, mask_secrets=True),
            }

        self._last_test[adapter_name] = {
            "timestamp": timestamp,
            "success": result["success"],
            "message": result["message"],
        }
        return result

    def test_all_connections(self) -> dict[str, dict]:
        """Test all adapter connections."""
        results = {}
        for name in self._configs:
            results[name] = self.test_connection(name)
        return results

    def get_connection_status(self) -> dict[str, dict]:
        """Get current connection status and last test results."""
        status = {}
        for name in self._configs:
            adapter = self._adapters.get(name)
            last_test = self._last_test.get(name, {})
            status[name] = {
                "adapter": name,
                "display_name": self._configs[name]["display_name"],
                "connected": adapter._connected if adapter else False,
                "configured": self._is_configured(name),
                "last_test": last_test.get("timestamp"),
                "last_test_success": last_test.get("success"),
                "last_test_message": last_test.get("message"),
                "last_updated": self._last_updated.get(name),
            }
        return status

    def get_history(self, limit: int = 20) -> list[dict]:
        """Get recent config change history."""
        return self._history[-limit:]

    def reset_config(self, adapter_name: str) -> dict:
        """Reset an adapter to its default config."""
        if adapter_name not in ADAPTER_DEFAULTS:
            return {"error": f"Unknown adapter: {adapter_name}"}

        self._configs[adapter_name] = copy.deepcopy(ADAPTER_DEFAULTS[adapter_name])
        self._last_updated[adapter_name] = datetime.now(timezone.utc).isoformat()
        self._reinstantiate_adapter(adapter_name)

        self._history.append({
            "timestamp": self._last_updated[adapter_name],
            "adapter": adapter_name,
            "field": "*",
            "old_value": "(custom)",
            "new_value": "(reset to defaults)",
        })

        return {
            "adapter": adapter_name,
            "config": self._format_config(
                adapter_name, self._configs[adapter_name], mask_secrets=True
            ),
            "message": "Reset to defaults",
        }

    #  Internals 

    def _get_flat_config(self, adapter_name: str) -> dict:
        """Extract flat key-value config from the structured format."""
        config = self._configs.get(adapter_name, {})
        flat = {}
        for key, field in config.get("fields", {}).items():
            flat[key] = field["value"]
        return flat

    def _is_configured(self, adapter_name: str) -> bool:
        """Check if all required fields have values."""
        config = self._configs.get(adapter_name, {})
        for key, field in config.get("fields", {}).items():
            if field.get("required") and not field["value"]:
                return False
        return True

    def _format_config(self, name: str, config: dict, mask_secrets: bool) -> dict:
        """Format config for API response."""
        fields = {}
        for key, field in config.get("fields", {}).items():
            value = field["value"]
            if mask_secrets and key in SECRET_FIELDS:
                display_value = _mask_secret(value) if value else ""
            else:
                display_value = value

            fields[key] = {
                "value": display_value,
                "raw_value": value if not mask_secrets else None,
                "type": field.get("type", "text"),
                "label": field.get("label", key),
                "required": field.get("required", False),
                "configured": bool(value),
            }

        return {
            "adapter": name,
            "display_name": config.get("display_name", name),
            "fields": fields,
            "configured": self._is_configured(name),
            "last_test": self._last_test.get(name),
            "last_updated": self._last_updated.get(name),
        }

    def _reinstantiate_adapter(self, name: str):
        """Re-create an adapter instance with updated config."""
        flat = self._get_flat_config(name)
        if name == "splunk":
            self._adapters[name] = SplunkAdapter(flat)
        elif name == "elk":
            self._adapters[name] = ELKAdapter(flat)
        elif name == "xsoar":
            self._adapters[name] = CortexXSOARAdapter(flat)
