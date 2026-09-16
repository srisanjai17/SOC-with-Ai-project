"""SOC Chat Engine — executes parsed queries and generates analyst-friendly responses.

Takes a ParsedQuery and a list of triage results, filters/sorts them,
and produces a structured response with text summary and data.
"""

from __future__ import annotations

from typing import Optional
from datetime import datetime, timezone

from .query_parser import (
    NLQueryParser,
    ParsedQuery,
    SEVERITY_ORDER,
    MITRE_TECHNIQUES,
)


class SOCChatEngine:
    """Execute NL queries against triage results and generate responses."""

    def __init__(self):
        self.parser = NLQueryParser()
        self._results: list[dict] = []
        self._alerts: dict = {}  # alert_id -> alert dict
        self._stats: dict = {}
        self._history: list[dict] = []

    def set_data(self, results: list[dict], alerts: dict = None, stats: dict = None):
        """Update the chat engine with current triage data."""
        self._results = results or []
        self._alerts = alerts or {}
        self._stats = stats or {}

    def query(self, text: str) -> dict:
        """Process a natural language query and return a response."""
        parsed = self.parser.parse(text)
        self._history.append({"query": text, "parsed_intent": parsed.intent})

        handler = {
            "help": self._handle_help,
            "summary": self._handle_summary,
            "stats": self._handle_stats,
            "count": self._handle_count,
            "top": self._handle_top,
            "explain": self._handle_explain,
            "search": self._handle_search,
        }.get(parsed.intent, self._handle_search)

        response = handler(parsed)
        response["query"] = text
        response["parsed_intent"] = parsed.intent
        return response

    def get_suggestions(self) -> list[str]:
        """Return suggested queries based on current data."""
        suggestions = []
        if not self._results:
            return [
                "Load demo alerts",
                "Show me critical alerts",
                "How many alerts do we have?",
                "What are the top threats?",
                "Show me help",
            ]

        # Dynamic suggestions based on data
        critical = [r for r in self._results if r.get("priority", {}).get("composite", 0) >= 7]
        if critical:
            suggestions.append(f"Show {len(critical)} critical alerts")

        categories = set()
        ips = set()
        users = set()
        for r in self._results:
            ex = r.get("explanation", {})
            if ex.get("mitre_mapping"):
                suggestions.append(f"Show alerts with {ex['mitre_mapping']}")
            # Try to extract IPs from summary
            summary = ex.get("summary", "")
            import re
            ip_matches = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', summary)
            ips.update(ip_matches[:3])

        if ips:
            suggestions.append(f"Show alerts from {list(ips)[0]}")

        suggestions.extend([
            "Show me the highest priority alert",
            "How many investigate alerts?",
            "Summary of all alerts",
        ])

        return suggestions[:6]

    #  Handlers 

    def _handle_help(self, q: ParsedQuery) -> dict:
        return {
            "text": (
                "I can help you query SOC alerts. Try asking:\n\n"
                "**Severity & Priority:**\n"
                "- \"Show me critical alerts\"\n"
                "- \"List high severity alerts\"\n"
                "- \"What's the highest priority alert?\"\n\n"
                "**Filtering:**\n"
                "- \"Show alerts from 10.0.5.32\"\n"
                "- \"Alerts for user svc-backup\"\n"
                "- \"Malware alerts in the last 24 hours\"\n"
                "- \"Show phishing alerts\"\n\n"
                "**MITRE ATT&CK:**\n"
                "- \"Show alerts with T1486\"\n"
                "- \"Ransomware technique alerts\"\n\n"
                "**Counts & Stats:**\n"
                "- \"How many alerts do we have?\"\n"
                "- \"Show me stats\"\n"
                "- \"Summary of all alerts\"\n\n"
                "**Actions:**\n"
                "- \"Show escalated alerts\"\n"
                "- \"What needs investigation?\""
            ),
            "data": [],
            "count": 0,
            "suggestions": self.get_suggestions(),
        }

    def _handle_summary(self, q: ParsedQuery) -> dict:
        results = self._get_filtered(q)
        total = len(self._results)
        kept = len(results)

        # Action distribution
        actions = {}
        sev_dist = {}
        cat_dist = {}
        mitre_dist = {}
        top_score = 0
        top_alert = None

        for r in results:
            action = r.get("action", "unknown")
            actions[action] = actions.get(action, 0) + 1
            score = r.get("priority", {}).get("composite", 0)
            if score > top_score:
                top_score = score
                top_alert = r

        lines = [
            f"**Alert Summary** — {kept} of {total} alerts match your query.",
            "",
        ]

        if actions:
            lines.append("**Actions:** " + ", ".join(f"{k}: {v}" for k, v in sorted(actions.items(), key=lambda x: -x[1])))

        if top_alert:
            ex = top_alert.get("explanation", {})
            lines.append(f"\n**Top alert:** [{top_alert.get('priority', {}).get('composite', 0):.1f}/10] {ex.get('summary', 'N/A')}")

        return {
            "text": "\n".join(lines),
            "data": [self._summarize_result(r) for r in results[:q.limit]],
            "count": kept,
            "suggestions": self.get_suggestions(),
        }

    def _handle_stats(self, q: ParsedQuery) -> dict:
        if not self._results:
            return {"text": "No alerts loaded yet. Load demo alerts to see stats.", "data": [], "count": 0, "suggestions": ["Load demo alerts"]}

        total = len(self._results)
        actions = {}
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        scores = []
        groups = set()
        mitre_counts = {}

        for r in self._results:
            action = r.get("action", "unknown")
            actions[action] = actions.get(action, 0) + 1
            score = r.get("priority", {}).get("composite", 0)
            scores.append(score)
            if score >= 7: sev_counts["critical"] += 1
            elif score >= 5: sev_counts["high"] += 1
            elif score >= 3: sev_counts["medium"] += 1
            elif score >= 1: sev_counts["low"] += 1
            else: sev_counts["info"] += 1
            if r.get("group_id"):
                groups.add(r["group_id"])
            mitre = r.get("explanation", {}).get("mitre_mapping")
            if mitre:
                mitre_counts[mitre] = mitre_counts.get(mitre, 0) + 1

        avg_score = sum(scores) / len(scores) if scores else 0
        top_mitre = sorted(mitre_counts.items(), key=lambda x: -x[1])[:5]

        lines = [
            f"**System Statistics** ({total} alerts)",
            "",
            f"**Average Score:** {avg_score:.1f}/10",
            f"**Correlated Groups:** {len(groups)}",
            "",
            "**Action Distribution:**",
        ]
        for action, count in sorted(actions.items(), key=lambda x: -x[1]):
            bar = "" * max(1, count * 20 // total)
            lines.append(f"  {action}: {count} ({count*100//total}%) {bar}")

        lines.append("\n**Severity Distribution:**")
        for sev, count in sev_counts.items():
            if count > 0:
                lines.append(f"  {sev.upper()}: {count}")

        if top_mitre:
            lines.append("\n**Top MITRE Techniques:**")
            for tech, count in top_mitre:
                desc = MITRE_TECHNIQUES.get(tech, "")
                lines.append(f"  {tech} ({desc}): {count}")

        return {"text": "\n".join(lines), "data": [], "count": total, "suggestions": self.get_suggestions()}

    def _handle_count(self, q: ParsedQuery) -> dict:
        results = self._get_filtered(q)
        count = len(results)

        # Determine what we're counting
        what = "alerts"
        if q.severity:
            what = f"{q.severity} alerts"
        elif q.category:
            what = f"{q.category} alerts"
        elif q.action:
            what = f"{q.action} alerts"
        elif q.source_ip:
            what = f"alerts from {q.source_ip}"
        elif q.user:
            what = f"alerts for user {q.user}"
        elif q.mitre_technique:
            what = f"alerts with {q.mitre_technique}"

        return {
            "text": f"**{count}** {what} found." if count > 0 else f"No {what} found.",
            "data": [self._summarize_result(r) for r in results[:q.limit]],
            "count": count,
            "suggestions": self.get_suggestions(),
        }

    def _handle_top(self, q: ParsedQuery) -> dict:
        results = self._get_filtered(q)
        results.sort(key=lambda r: r.get("priority", {}).get("composite", 0), reverse=True)
        top_n = results[:q.limit]

        if not top_n:
            return {"text": "No alerts match your query.", "data": [], "count": 0, "suggestions": self.get_suggestions()}

        lines = [f"**Top {len(top_n)} alerts:**\n"]
        for i, r in enumerate(top_n, 1):
            score = r.get("priority", {}).get("composite", 0)
            summary = r.get("explanation", {}).get("summary", "N/A")
            action = r.get("action", "unknown")
            mitre = r.get("explanation", {}).get("mitre_mapping", "")
            lines.append(f"{i}. **[{score:.1f}/10]** [{action.upper()}] {summary}")
            if mitre:
                lines[-1] += f" ({mitre})"

        return {
            "text": "\n".join(lines),
            "data": [self._summarize_result(r) for r in top_n],
            "count": len(top_n),
            "suggestions": self.get_suggestions(),
        }

    def _handle_explain(self, q: ParsedQuery) -> dict:
        results = self._get_filtered(q)
        if not results:
            return {"text": "No matching alerts found to explain.", "data": [], "count": 0, "suggestions": self.get_suggestions()}

        r = results[0]
        ex = r.get("explanation", {})
        shap = ex.get("shap_attributions", {})
        narrative = shap.get("narrative", "")
        reasoning = ex.get("reasoning", "")
        recs = ex.get("recommended_actions", [])

        lines = [
            f"**Alert Explanation** — {ex.get('summary', 'N/A')}",
            "",
            reasoning[:500] if reasoning else narrative,
        ]

        if recs:
            lines.append("\n**Recommended Actions:**")
            for a in recs[:5]:
                lines.append(f"  → {a}")

        trust_indicators = shap.get("trust_indicators", [])
        if trust_indicators:
            lines.append("\n**Trust Indicators:**")
            for ind in trust_indicators:
                lines.append(f"  {ind.get('icon', '')} {ind.get('label', '')}: {ind.get('detail', '')}")

        return {
            "text": "\n".join(lines),
            "data": [self._summarize_result(r)],
            "count": 1,
            "suggestions": self.get_suggestions(),
        }

    def _handle_search(self, q: ParsedQuery) -> dict:
        results = self._get_filtered(q)

        if not results and q.raw_text:
            # Try a broader keyword search
            results = self._keyword_search(q)

        if not results:
            return {
                "text": f"No alerts found matching your query. Try different terms or check the filter options.",
                "data": [],
                "count": 0,
                "suggestions": self.get_suggestions(),
            }

        lines = [f"Found **{len(results)}** matching alerts:\n"]
        for r in results[:q.limit]:
            score = r.get("priority", {}).get("composite", 0)
            summary = r.get("explanation", {}).get("summary", "N/A")
            action = r.get("action", "unknown")
            lines.append(f"- **[{score:.1f}/10]** [{action.upper()}] {summary}")

        if len(results) > q.limit:
            lines.append(f"\n... and {len(results) - q.limit} more.")

        return {
            "text": "\n".join(lines),
            "data": [self._summarize_result(r) for r in results[:q.limit]],
            "count": len(results),
            "suggestions": self.get_suggestions(),
        }

    #  Filtering 

    def _get_filtered(self, q: ParsedQuery) -> list[dict]:
        """Filter results based on parsed query criteria."""
        results = list(self._results)

        if q.severity:
            target_range = range(SEVERITY_ORDER.get(q.severity, 0), SEVERITY_ORDER.get(q.severity, 0) + 1)
            results = [r for r in results if self._severity_in_range(r, target_range)]
        elif q.severity_min:
            min_level = SEVERITY_ORDER.get(q.severity_min, 0)
            results = [r for r in results if self._severity_level(r) >= min_level]

        if q.time_range_hours:
            # For demo data, we don't have real timestamps, so skip time filtering
            # In production, filter by alert timestamp
            pass

        if q.category:
            results = [r for r in results if self._matches_category(r, q.category)]

        if q.source_ip:
            ip = q.source_ip
            results = [r for r in results if ip in str(r)]

        if q.user:
            user = q.user.lower()
            results = [r for r in results if user in str(r).lower()]

        if q.hostname:
            host = q.hostname.lower()
            results = [r for r in results if host in str(r).lower()]

        if q.mitre_technique:
            tech = q.mitre_technique.upper()
            results = [r for r in results if tech in str(r.get("explanation", {}).get("mitre_mapping", "")).upper()]

        if q.action:
            action = q.action.lower()
            results = [r for r in results if r.get("action", "").lower() == action]

        # Sort
        if q.sort_by == "score":
            results.sort(key=lambda r: r.get("priority", {}).get("composite", 0), reverse=q.sort_desc)
        elif q.sort_by == "severity":
            results.sort(key=lambda r: self._severity_level(r), reverse=q.sort_desc)

        return results

    def _severity_level(self, r: dict) -> int:
        score = r.get("priority", {}).get("composite", 0)
        if score >= 7: return 4  # critical
        if score >= 5: return 3  # high
        if score >= 3: return 2  # medium
        if score >= 1: return 1  # low
        return 0  # info

    def _severity_in_range(self, r: dict, target_range: range) -> bool:
        return self._severity_level(r) in target_range

    def _matches_category(self, r: dict, category: str) -> bool:
        summary = str(r.get("explanation", {}).get("summary", "")).lower()
        reasoning = str(r.get("explanation", {}).get("reasoning", "")).lower()
        combined = summary + " " + reasoning
        cat_keywords = {
            "malware": ["malware", "ransomware", "encrypt"],
            "phishing": ["phishing", "phish"],
            "brute_force": ["brute", "failed login", "password"],
            "data_exfiltration": ["exfiltrat", "data transfer", "2gb"],
            "lateral_movement": ["lateral", "psexec"],
            "credential_access": ["credential", "mimikatz", "dump"],
            "command_and_control": ["c2", "command", "beacon", "emotet"],
            "initial_access": ["initial access", "exploit"],
            "persistence": ["persist", "scheduled task"],
            "execution": ["powershell", "execution", "cmd.exe"],
            "defense_evasion": ["evasion", "obfusc"],
            "discovery": ["scan", "recon"],
        }
        keywords = cat_keywords.get(category, [category])
        return any(kw in combined for kw in keywords)

    def _keyword_search(self, q: ParsedQuery) -> list[dict]:
        """Fallback: search all result text for keywords from the query."""
        words = [w for w in q.raw_text.lower().split() if len(w) > 2]
        stop_words = {"show", "me", "the", "what", "are", "how", "many", "does", "have", "list", "for", "with", "from", "that", "this", "all", "and", "the", "has", "was"}
        keywords = [w for w in words if w not in stop_words]

        if not keywords:
            return []

        results = []
        for r in self._results:
            text = str(r).lower()
            if any(kw in text for kw in keywords):
                results.append(r)

        return results

    def _summarize_result(self, r: dict) -> dict:
        """Create a compact summary of a result for the response data."""
        priority = r.get("priority", {})
        explanation = r.get("explanation", {})
        return {
            "alert_id": r.get("alert_id", ""),
            "score": priority.get("composite", 0),
            "action": r.get("action", ""),
            "summary": explanation.get("summary", ""),
            "mitre": explanation.get("mitre_mapping", ""),
            "group_id": r.get("group_id", ""),
        }
