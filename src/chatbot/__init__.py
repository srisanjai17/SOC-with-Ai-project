"""SOC Analyst Chatbot — natural language query interface for alert data.

Allows analysts to ask questions like:
- "Show me critical alerts in the last 24 hours"
- "What's the highest priority alert?"
- "Show alerts from 10.0.5.32"
- "How many phishing alerts do we have?"
- "What MITRE techniques are most common?"
- "Show alerts for user svc-backup"
"""

from .query_parser import NLQueryParser
from .chat_engine import SOCChatEngine

__all__ = ["NLQueryParser", "SOCChatEngine"]
