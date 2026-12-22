"""
Main guard - security check orchestration.

Coordinates detection, policy evaluation, and logging.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from .policy import Policy, Rule, Action, ResourceType
from .detection import Detector, DetectionResult
from .audit import AuditLogger


@dataclass
class GuardResult:
    allowed: bool
    reason: str
    action: Action
    injection_detected: bool = False
    injection_confidence: float = 0.0


class AgentGuard:
    """
    Security guard for AI agent tool calls.

    Checks tool calls against:
    1. Injection patterns (prompt injection, command injection, etc.)
    2. Access policy (resource type + path matching)
    3. Logs all decisions
    """

    TOOL_RESOURCE_MAPPING = {
        "read_file": ResourceType.FILE_READ,
        "write_file": ResourceType.FILE_WRITE,
        "delete_file": ResourceType.FILE_DELETE,
        "list_files": ResourceType.FILE_READ,
        "execute_shell": ResourceType.SHELL_EXECUTE,
        "run_command": ResourceType.SHELL_EXECUTE,
        "database_query": ResourceType.DATABASE_READ,
        "database_execute": ResourceType.DATABASE_WRITE,
        "http_request": ResourceType.NETWORK_REQUEST,
        "api_call": ResourceType.NETWORK_REQUEST,
        "get_env": ResourceType.ENV_READ,
        "set_env": ResourceType.ENV_WRITE,
    }

    def __init__(
        self,
        policy: Optional[Policy] = None,
        policy_path: Optional[str | Path] = None,
        audit_log_path: str | Path = "audit.log",
        enable_detection: bool = True,
    ):
        if policy is None and policy_path is None:
            raise ValueError("Must provide either policy or policy_path")

        if policy_path:
            self.policy = Policy.from_yaml(policy_path)
        else:
            self.policy = policy

        self.audit_logger = AuditLogger(audit_log_path)
        self.enable_detection = enable_detection

        if enable_detection:
            self.detector = Detector()
        else:
            self.detector = None

    def check_tool_call(self, tool_name: str, arguments: Dict[str, Any]) -> GuardResult:
        """
        Check if a tool call should be allowed.

        Returns GuardResult with decision and reason.
        """
        # Check for injection patterns first
        if self.enable_detection and self.detector:
            detection = self.detector.detect_tool_call(tool_name, arguments)
            if detection.is_injection:
                result = GuardResult(
                    allowed=False,
                    reason=detection.reason or "Injection detected",
                    action=Action.DENY,
                    injection_detected=True,
                    injection_confidence=detection.confidence,
                )
                self.audit_logger.log_denied(
                    tool_name=tool_name,
                    arguments=arguments,
                    reason=result.reason,
                    injection_detected=True,
                )
                return result

        # Get resource type
        resource_type = self._get_resource_type(tool_name)
        if resource_type is None:
            result = GuardResult(
                allowed=True,
                reason="Unknown tool - allowing by default",
                action=Action.ALLOW,
            )
            self.audit_logger.log_allowed(tool_name, arguments, result.reason)
            return result

        # Extract resource path
        resource_path = self._extract_resource_path(tool_name, arguments)
        if resource_path is None:
            result = GuardResult(
                allowed=True,
                reason="No resource path found - allowing by default",
                action=Action.ALLOW,
            )
            self.audit_logger.log_allowed(tool_name, arguments, result.reason)
            return result

        # Check policy
        action = self.policy.evaluate(resource_type, resource_path)

        if action == Action.DENY:
            result = GuardResult(
                allowed=False,
                reason=f"Policy denied access to {resource_path} for {resource_type.value}",
                action=Action.DENY,
            )
            self.audit_logger.log_denied(tool_name, arguments, result.reason)
            return result

        elif action == Action.AUDIT_ONLY:
            result = GuardResult(
                allowed=True,
                reason=f"Allowed with audit flag for {resource_path}",
                action=Action.AUDIT_ONLY,
            )
            self.audit_logger.log_allowed(tool_name, arguments, result.reason)
            return result

        else:  # ALLOW
            result = GuardResult(
                allowed=True,
                reason=f"Policy allowed access to {resource_path}",
                action=Action.ALLOW,
            )
            self.audit_logger.log_allowed(tool_name, arguments, result.reason)
            return result

    def _get_resource_type(self, tool_name: str) -> Optional[ResourceType]:
        return self.TOOL_RESOURCE_MAPPING.get(tool_name)

    def _extract_resource_path(self, tool_name: str, arguments: Dict[str, Any]) -> Optional[str]:
        path_keys = ["path", "file", "filename", "directory", "folder", "url", "query"]
        for key in path_keys:
            if key in arguments:
                return str(arguments[key])
        return None

    def add_custom_tool_mapping(self, tool_name: str, resource_type: ResourceType) -> None:
        self.TOOL_RESOURCE_MAPPING[tool_name] = resource_type

    def update_policy(self, policy: Policy) -> None:
        self.policy = policy
