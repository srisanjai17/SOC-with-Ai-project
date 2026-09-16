"""Custom Dashboard Widgets — configurable dashboard components.

Analysts can:
  - Create custom widgets (chart, table, metric, map, timeline)
  - Configure widget data sources and display options
  - Arrange widgets in a grid layout
  - Save widget presets
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional
from enum import Enum


class WidgetType(str, Enum):
    METRIC = "metric"          # Single number with label
    CHART = "chart"            # Line/bar/pie chart
    TABLE = "table"            # Data table
    MAP = "map"                # Geographic map
    TIMELINE = "timeline"      # Event timeline
    LIST = "list"              # Simple list
    GAUGE = "gauge"            # Progress/gauge
    HEATMAP = "heatmap"        # Grid heatmap
    TOP_N = "top_n"            # Top N items
    SPARKLINE = "sparkline"    # Mini chart


class DataSource(str, Enum):
    ALERTS = "alerts"
    THREATS = "threats"
    NETWORK = "network"
    FILES = "files"
    AI_MODELS = "ai_models"
    TRUST = "trust"
    CAPTURE = "capture"
    RESPONSE = "response"
    PLAYBOOKS = "playbooks"
    DRIFT = "drift"
    KILL_CHAIN = "kill_chain"
    FORENSICS = "forensics"
    CUSTOM_QUERY = "custom_query"


@dataclass
class WidgetConfig:
    """Configuration for a dashboard widget."""
    widget_id: str
    widget_type: WidgetType
    title: str
    source: DataSource
    position: dict = field(default_factory=lambda: {"x": 0, "y": 0, "w": 4, "h": 3})
    options: dict = field(default_factory=dict)
    refresh_interval: int = 30  # seconds
    enabled: bool = True
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "widget_id": self.widget_id,
            "widget_type": self.widget_type.value,
            "title": self.title,
            "source": self.source.value,
            "position": self.position,
            "options": self.options,
            "refresh_interval": self.refresh_interval,
            "enabled": self.enabled,
        }


#  Predefined Widget Presets 

DEFAULT_WIDGETS = [
    WidgetConfig(
        widget_id="W-METRIC-001",
        widget_type=WidgetType.METRIC,
        title="Total Alerts",
        source=DataSource.ALERTS,
        options={"field": "total", "color": "#ef4444", "icon": "alert"},
        position={"x": 0, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-METRIC-002",
        widget_type=WidgetType.METRIC,
        title="Threats Detected",
        source=DataSource.THREATS,
        options={"field": "total_threats", "color": "#f97316", "icon": "shield"},
        position={"x": 2, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-METRIC-003",
        widget_type=WidgetType.METRIC,
        title="Trust Score",
        source=DataSource.TRUST,
        options={"field": "trust_score", "max": 100, "color": "#22c55e", "icon": "check"},
        position={"x": 4, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-METRIC-004",
        widget_type=WidgetType.METRIC,
        title="Packets/sec",
        source=DataSource.CAPTURE,
        options={"field": "packets_per_second", "color": "#3b82f6", "icon": "network"},
        position={"x": 6, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-CHART-001",
        widget_type=WidgetType.CHART,
        title="Alerts Over Time",
        source=DataSource.ALERTS,
        options={"chart_type": "line", "time_window": "24h", "group_by": "hour"},
        position={"x": 0, "y": 2, "w": 4, "h": 3},
    ),
    WidgetConfig(
        widget_id="W-CHART-002",
        widget_type=WidgetType.CHART,
        title="Threat Categories",
        source=DataSource.THREATS,
        options={"chart_type": "pie", "group_by": "category"},
        position={"x": 4, "y": 2, "w": 4, "h": 3},
    ),
    WidgetConfig(
        widget_id="W-TOP-001",
        widget_type=WidgetType.TOP_N,
        title="Top Threat IPs",
        source=DataSource.THREATS,
        options={"field": "source_ip", "count": 10, "sort_by": "threat_score"},
        position={"x": 0, "y": 5, "w": 4, "h": 3},
    ),
    WidgetConfig(
        widget_id="W-TABLE-001",
        widget_type=WidgetType.TABLE,
        title="Recent Alerts",
        source=DataSource.ALERTS,
        options={"columns": ["title", "severity", "source_ip", "threat_score", "timestamp"], "limit": 10},
        position={"x": 4, "y": 5, "w": 4, "h": 3},
    ),
    WidgetConfig(
        widget_id="W-MAP-001",
        widget_type=WidgetType.MAP,
        title="Threat Map",
        source=DataSource.FORENSICS,
        options={"map_type": "world", "show_attacks": True},
        position={"x": 0, "y": 8, "w": 8, "h": 4},
    ),
    WidgetConfig(
        widget_id="W-GAUGE-001",
        widget_type=WidgetType.GAUGE,
        title="AI Model Accuracy",
        source=DataSource.AI_MODELS,
        options={"metric": "accuracy", "min": 0, "max": 100, "unit": "%"},
        position={"x": 8, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-GAUGE-002",
        widget_type=WidgetType.GAUGE,
        title="False Positive Rate",
        source=DataSource.ALERTS,
        options={"metric": "fp_rate", "min": 0, "max": 100, "unit": "%", "invert_color": True},
        position={"x": 10, "y": 0, "w": 2, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-LIST-001",
        widget_type=WidgetType.LIST,
        title="Active Playbooks",
        source=DataSource.PLAYBOOKS,
        options={"filter": "enabled", "show_stats": True},
        position={"x": 8, "y": 2, "w": 4, "h": 3},
    ),
    WidgetConfig(
        widget_id="W-SPARK-001",
        widget_type=WidgetType.SPARKLINE,
        title="Threat Score Trend",
        source=DataSource.THREATS,
        options={"field": "threat_score", "window": "1h"},
        position={"x": 8, "y": 5, "w": 4, "h": 2},
    ),
    WidgetConfig(
        widget_id="W-Timeline-001",
        widget_type=WidgetType.TIMELINE,
        title="Kill Chain Timeline",
        source=DataSource.KILL_CHAIN,
        options={"show_mitre": True, "group_by": "stage"},
        position={"x": 0, "y": 12, "w": 12, "h": 4},
    ),
]


class WidgetManager:
    """Manages dashboard widgets."""

    def __init__(self):
        self._widgets: dict[str, WidgetConfig] = {}
        self._widget_counter = 0

        # Load defaults
        for w in DEFAULT_WIDGETS:
            self._widgets[w.widget_id] = w

    def get_widgets(self) -> list[dict]:
        """Get all widgets."""
        return [w.to_dict() for w in self._widgets.values()]

    def get_widget(self, widget_id: str) -> Optional[dict]:
        """Get a specific widget."""
        w = self._widgets.get(widget_id)
        return w.to_dict() if w else None

    def create_widget(self, widget_type: str, title: str, source: str,
                      options: dict = None, position: dict = None) -> dict:
        """Create a new widget."""
        self._widget_counter += 1
        wid = f"W-{self._widget_counter:04d}"

        widget = WidgetConfig(
            widget_id=wid,
            widget_type=WidgetType(widget_type),
            title=title,
            source=DataSource(source),
            options=options or {},
            position=position or {"x": 0, "y": 0, "w": 4, "h": 3},
        )

        self._widgets[wid] = widget
        return widget.to_dict()

    def update_widget(self, widget_id: str, **kwargs) -> bool:
        """Update widget configuration."""
        w = self._widgets.get(widget_id)
        if not w:
            return False

        if "title" in kwargs:
            w.title = kwargs["title"]
        if "position" in kwargs:
            w.position = kwargs["position"]
        if "options" in kwargs:
            w.options = kwargs["options"]
        if "refresh_interval" in kwargs:
            w.refresh_interval = kwargs["refresh_interval"]
        if "enabled" in kwargs:
            w.enabled = kwargs["enabled"]

        return True

    def delete_widget(self, widget_id: str) -> bool:
        """Delete a widget."""
        return self._widgets.pop(widget_id, None) is not None

    def get_presets(self) -> dict:
        """Get available widget presets."""
        return {
            "metric": {"type": "metric", "description": "Single number with label and color"},
            "chart_line": {"type": "chart", "chart_type": "line", "description": "Line chart over time"},
            "chart_bar": {"type": "chart", "chart_type": "bar", "description": "Bar chart comparison"},
            "chart_pie": {"type": "chart", "chart_type": "pie", "description": "Pie chart distribution"},
            "table": {"type": "table", "description": "Data table with sortable columns"},
            "top_n": {"type": "top_n", "description": "Top N items ranked by metric"},
            "gauge": {"type": "gauge", "description": "Progress gauge with thresholds"},
            "heatmap": {"type": "heatmap", "description": "Grid heatmap visualization"},
            "timeline": {"type": "timeline", "description": "Event timeline with stages"},
            "map": {"type": "map", "description": "Geographic threat map"},
            "sparkline": {"type": "sparkline", "description": "Mini trend chart"},
            "list": {"type": "list", "description": "Simple item list"},
        }

    def get_stats(self) -> dict:
        """Get widget manager statistics."""
        type_counts = {}
        for w in self._widgets.values():
            t = w.widget_type.value
            type_counts[t] = type_counts.get(t, 0) + 1

        return {
            "total_widgets": len(self._widgets),
            "enabled_widgets": sum(1 for w in self._widgets.values() if w.enabled),
            "widget_types": type_counts,
            "sources_used": list(set(w.source.value for w in self._widgets.values())),
        }


# Singleton
widget_manager = WidgetManager()
