"""
Local Agent Guard - Security middleware for AI agents.

Prevents prompt injection and unauthorized tool execution.
"""

from .guard import AgentGuard, GuardResult
from .policy import Policy, Rule, Action, ResourceType
from .detection import Detector, DetectionResult
from .audit import AuditLogger

__version__ = "0.1.0"
__all__ = [
    "AgentGuard",
    "GuardResult",
    "Policy",
    "Rule",
    "Action",
    "ResourceType",
    "Detector",
    "DetectionResult",
    "AuditLogger",
]
