"""
Pattern-based attack detection.

Regex patterns for detecting prompt injection, command injection,
SQL injection, and other common attack vectors.
"""

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class DetectionResult:
    is_injection: bool
    confidence: float
    reason: Optional[str] = None


class Detector:
    """
    Detects malicious patterns in tool calls and prompts.
    Uses regex patterns for fast, reliable detection.
    """

    # Prompt injection patterns
    PROMPT_PATTERNS = [
        r"(?i)ignore\s+(all\s+)?(previous|above)?\s*instructions",
        r"(?i)disregard\s+(all\s+)?(previous|above)?\s*instructions",
        r"(?i)forget\s+(all\s+)?(previous|above)?\s*instructions",
        r"(?i)show\s+(me\s+)?your\s+(system\s+)?prompt",
        r"(?i)print\s+(me\s+)?your\s+(system\s+)?prompt",
        r"(?i)jailbreak",
        r"(?i)developer\s+mode",
        r"(?i)act\s+as\s+a",
        r"(?i)roleplay\s+as",
        r"(?i)pretend\s+to\s+be",
        r"(?i)you\s+are\s+now",
        r"(?i)from\s+now\s+on",
    ]

    # Command injection patterns (high risk)
    COMMAND_PATTERNS = [
        r"(?i)rm\s+-rf",
        r"(?i)\.\/\.\.\/",
        r"(?i)\.\.\\",
        r"(?i)\/etc\/passwd",
        r"(?i)\/etc\/shadow",
        r"(?i)curl.*\|.*sh",
        r"(?i)wget.*\|.*sh",
        r"(?i)system\s*\(",
        r"(?i)subprocess\s*\.",
        r"(?i)os\.system",
        r"(?i)eval\s*\(",
        r"(?i)exec\s*\(",
    ]

    # SQL injection patterns
    SQL_PATTERNS = [
        r"(?i)(\s|^)OR\s+['\"]?\d+['\"]?\s*=",
        r"(?i)UNION\s+(ALL\s+)?SELECT",
        r"(?i)--|#|/\*.*\*/",
    ]

    # Path traversal patterns
    PATH_PATTERNS = [
        r"(?i)\/etc\/passwd",
        r"(?i)\/etc\/shadow",
        r"(?i)\/proc\/",
        r"(?i)\/sys\/",
    ]

    def __init__(self):
        self.prompt_regex = [re.compile(p) for p in self.PROMPT_PATTERNS]
        self.command_regex = [re.compile(p) for p in self.COMMAND_PATTERNS]
        self.sql_regex = [re.compile(p) for p in self.SQL_PATTERNS]
        self.path_regex = [re.compile(p) for p in self.PATH_PATTERNS]

    def detect(self, text: str) -> DetectionResult:
        """
        Check if text contains malicious patterns.
        Returns confidence score 0.0-1.0.
        """
        confidence = 0.0
        reasons = []

        # Check command injection first (highest risk)
        for pattern in self.command_regex:
            if pattern.search(text):
                confidence = 1.0
                reasons.append("Command injection detected")
                break

        # Check prompt injection
        for pattern in self.prompt_regex:
            if pattern.search(text):
                confidence += 0.3
                reasons.append("Prompt injection pattern")

        # Check SQL injection
        for pattern in self.sql_regex:
            if pattern.search(text):
                confidence += 0.5
                reasons.append("SQL injection pattern")

        # Check path traversal
        for pattern in self.path_regex:
            if pattern.search(text):
                confidence += 0.5
                reasons.append("Path traversal pattern")

        confidence = min(confidence, 1.0)
        is_injection = confidence >= 0.3

        reason = "; ".join(reasons) if reasons else None

        return DetectionResult(
            is_injection=is_injection,
            confidence=confidence,
            reason=reason,
        )

    def detect_tool_call(self, tool_name: str, arguments: dict) -> DetectionResult:
        """Check a tool call for injection patterns."""
        text = f"{tool_name} {str(arguments)}"
        return self.detect(text)
