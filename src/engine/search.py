"""Advanced full-text search engine with fuzzy matching.

Provides cross-entity search across alerts, incidents, audit logs,
and reports with faceted results and relevance scoring.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, Any


@dataclass
class SearchResult:
    """A single search result."""
    entity_type: str   # alert, incident, audit, report
    entity_id: str
    title: str
    snippet: str
    relevance: float
    timestamp: float
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "title": self.title,
            "snippet": self.snippet,
            "relevance": round(self.relevance, 3),
            "timestamp": self.timestamp,
            "timestamp_human": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(self.timestamp)),
            "metadata": self.metadata,
        }


class SearchEngine:
    """Full-text search with fuzzy matching and faceted results."""

    def __init__(self):
        self._documents: dict[str, dict] = {}  # id -> {type, title, text, timestamp, metadata}
        self._stop_words = {
            "the", "a", "an", "is", "are", "was", "were", "be", "been", "being",
            "have", "has", "had", "do", "does", "did", "will", "would", "could",
            "should", "may", "might", "shall", "can", "to", "of", "in", "for",
            "on", "with", "at", "by", "from", "as", "into", "through", "during",
            "before", "after", "above", "below", "between", "and", "but", "or",
            "not", "no", "nor", "so", "yet", "both", "each", "few", "more",
            "most", "other", "some", "such", "than", "too", "very", "just",
        }

    def index_document(self, doc_id: str, doc_type: str, title: str,
                       text: str, timestamp: float, metadata: Optional[dict] = None):
        """Index a document for search."""
        self._documents[doc_id] = {
            "type": doc_type,
            "title": title,
            "text": text,
            "timestamp": timestamp,
            "metadata": metadata or {},
        }

    def index_alert(self, alert_id: str, title: str, description: str,
                    category: str, severity: str, source_ip: str = "",
                    timestamp: Optional[float] = None):
        """Index an alert for search."""
        text = f"{title} {description} {category} {severity} {source_ip}"
        self.index_document(
            f"alert:{alert_id}", "alert", title, text,
            timestamp or time.time(),
            {"category": category, "severity": severity, "source_ip": source_ip},
        )

    def index_incident(self, incident_id: str, title: str, description: str,
                       severity: str, status: str = "open", timestamp: Optional[float] = None):
        """Index an incident for search."""
        text = f"{title} {description} {severity} {status}"
        self.index_document(
            f"incident:{incident_id}", "incident", title, text,
            timestamp or time.time(),
            {"severity": severity, "status": status},
        )

    def index_audit(self, entry_id: str, action: str, detail: str,
                    username: str, timestamp: float):
        """Index an audit entry for search."""
        text = f"{action} {detail} {username}"
        self.index_document(
            f"audit:{entry_id}", "audit", f"{action} by {username}", text,
            timestamp,
            {"action": action, "username": username},
        )

    def search(self, query: str, entity_types: Optional[list[str]] = None,
               limit: int = 20, offset: int = 0) -> dict:
        """Search across all indexed documents."""
        start = time.time()
        tokens = self._tokenize(query)
        if not tokens:
            return {"results": [], "total": 0, "facets": {}, "query_time_ms": 0}

        # Score each document
        scored = []
        for doc_id, doc in self._documents.items():
            if entity_types and not any(doc["type"] == t for t in entity_types):
                continue

            relevance = self._compute_relevance(tokens, doc)
            if relevance > 0:
                snippet = self._generate_snippet(doc["text"], tokens)
                entity_type, entity_id = doc_id.split(":", 1)
                scored.append(SearchResult(
                    entity_type=entity_type,
                    entity_id=entity_id,
                    title=doc["title"],
                    snippet=snippet,
                    relevance=relevance,
                    timestamp=doc["timestamp"],
                    metadata=doc["metadata"],
                ))

        # Sort by relevance then recency
        scored.sort(key=lambda r: (r.relevance, r.timestamp), reverse=True)
        total = len(scored)
        page = scored[offset:offset + limit]

        # Compute facets
        facets = self._compute_facets(scored)

        elapsed = (time.time() - start) * 1000
        return {
            "results": [r.to_dict() for r in page],
            "total": total,
            "facets": facets,
            "query_time_ms": round(elapsed, 2),
            "offset": offset,
            "limit": limit,
        }

    def _tokenize(self, text: str) -> list[str]:
        """Tokenize search query into meaningful tokens."""
        text = text.lower()
        tokens = re.findall(r"[a-z0-9_.@#\-]+", text)
        return [t for t in tokens if t not in self._stop_words and len(t) > 1]

    def _compute_relevance(self, tokens: list[str], doc: dict) -> float:
        """Compute relevance score between query tokens and document."""
        title_lower = doc["title"].lower()
        text_lower = doc["text"].lower()
        score = 0.0

        for token in tokens:
            # Exact title match (highest weight)
            if token in title_lower:
                score += 3.0
                # Whole word match in title
                if re.search(r'\b' + re.escape(token) + r'\b', title_lower):
                    score += 2.0

            # Exact text match
            if token in text_lower:
                score += 1.0
                # Whole word match in text
                if re.search(r'\b' + re.escape(token) + r'\b', text_lower):
                    score += 0.5

            # Fuzzy match (substring)
            for word in text_lower.split():
                if token in word and token != word:
                    score += 0.3

        # Boost recent documents
        age_hours = (time.time() - doc["timestamp"]) / 3600
        recency_boost = max(0, 1.0 - age_hours / 168)  # Decay over 1 week
        score *= (1.0 + recency_boost * 0.2)

        return score

    def _generate_snippet(self, text: str, tokens: list[str], max_len: int = 200) -> str:
        """Generate a snippet with highlighted matching terms."""
        text_lower = text.lower()
        best_pos = 0
        best_score = 0

        # Find the position with the most token matches
        words = text.split()
        for i in range(len(words)):
            window = " ".join(words[i:i + 20]).lower()
            score = sum(1 for t in tokens if t in window)
            if score > best_score:
                best_score = score
                best_pos = i

        snippet = " ".join(words[best_pos:best_pos + 30])
        if len(snippet) > max_len:
            snippet = snippet[:max_len] + "..."

        # Highlight tokens
        for token in tokens:
            pattern = re.compile(r'(' + re.escape(token) + r')', re.IGNORECASE)
            snippet = pattern.sub(r'**\1**', snippet)

        return snippet

    def _compute_facets(self, results: list[SearchResult]) -> dict:
        """Compute faceted search results."""
        type_counts = defaultdict(int)
        severity_counts = defaultdict(int)
        category_counts = defaultdict(int)

        for r in results:
            type_counts[r.entity_type] += 1
            sev = r.metadata.get("severity", "unknown")
            severity_counts[sev] += 1
            cat = r.metadata.get("category", "unknown")
            if cat != "unknown":
                category_counts[cat] += 1

        return {
            "by_type": dict(type_counts),
            "by_severity": dict(severity_counts),
            "by_category": dict(category_counts),
        }

    def get_stats(self) -> dict:
        types = defaultdict(int)
        for doc in self._documents.values():
            types[doc["type"]] += 1
        return {
            "total_documents": len(self._documents),
            "by_type": dict(types),
        }


# Singleton
search_engine = SearchEngine()
