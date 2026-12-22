"""
Audit logging - JSON line-based logging.

Logs all security decisions for debugging and forensics.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


class AuditLogger:
    """JSON line-based audit logger."""

    def __init__(self, log_path: str | Path = "audit.log"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: Dict[str, Any]) -> None:
        """Write an event to the log file."""
        event["timestamp"] = datetime.now(timezone.utc).isoformat()
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    def log_allowed(self, tool_name: str, arguments: Dict[str, Any], reason: Optional[str] = None) -> None:
        self.log({
            "event_type": "tool_call",
            "tool_name": tool_name,
            "arguments": arguments,
            "decision": "allowed",
            "reason": reason,
        })

    def log_denied(self, tool_name: str, arguments: Dict[str, Any], reason: str, injection_detected: bool = False) -> None:
        self.log({
            "event_type": "tool_call",
            "tool_name": tool_name,
            "arguments": arguments,
            "decision": "denied",
            "reason": reason,
            "injection_detected": injection_detected,
        })

    def read_logs(self, limit: Optional[int] = None) -> list[Dict[str, Any]]:
        """Read log file, newest first."""
        if not self.log_path.exists():
            return []

        events = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    events.append(json.loads(line))

        events = events[::-1]
        if limit:
            events = events[:limit]
        return events
