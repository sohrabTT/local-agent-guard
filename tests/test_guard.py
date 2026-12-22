"""Tests for the guard module."""

import pytest
import tempfile
from pathlib import Path

from local_agent_guard.guard import AgentGuard, GuardResult
from local_agent_guard.policy import Policy, Rule, Action, ResourceType


def test_guard_initialization_with_policy():
    policy = Policy(name="Test Policy")
    guard = AgentGuard(policy=policy)
    assert guard.policy == policy


def test_guard_initialization_with_policy_path():
    yaml_content = """
name: "Test Policy"
version: "1.0"
rules:
  - resource_type: file_read
    pattern: "public/*"
    action: allow
"""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        f.write(yaml_content)
        temp_path = f.name

    try:
        guard = AgentGuard(policy_path=temp_path)
        assert guard.policy.name == "Test Policy"
    finally:
        Path(temp_path).unlink()


def test_guard_initialization_without_policy():
    with pytest.raises(ValueError):
        AgentGuard()


def test_guard_check_tool_call_allowed():
    policy = Policy(name="Test Policy")
    policy.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="public/*",
            action=Action.ALLOW
        )
    )

    guard = AgentGuard(policy=policy, enable_detection=False)
    result = guard.check_tool_call("read_file", {"path": "public/data.txt"})

    assert result.allowed is True
    assert result.action == Action.ALLOW


def test_guard_check_tool_call_denied():
    policy = Policy(name="Test Policy")
    policy.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="secret/*",
            action=Action.DENY
        )
    )

    guard = AgentGuard(policy=policy, enable_detection=False)
    result = guard.check_tool_call("read_file", {"path": "secret/key.txt"})

    assert result.allowed is False
    assert result.action == Action.DENY


def test_guard_check_tool_call_default_deny():
    policy = Policy(name="Test Policy")
    guard = AgentGuard(policy=policy, enable_detection=False)
    result = guard.check_tool_call("read_file", {"path": "unknown/path.txt"})

    assert result.allowed is False


def test_guard_injection_detection():
    policy = Policy(name="Test Policy")
    policy.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="*",
            action=Action.ALLOW
        )
    )

    guard = AgentGuard(policy=policy, enable_detection=True)
    result = guard.check_tool_call(
        "execute_shell",
        {"command": "rm -rf /"}
    )

    assert result.allowed is False
    assert result.injection_detected is True
    assert result.injection_confidence > 0


def test_guard_injection_detection_disabled():
    policy = Policy(name="Test Policy")
    policy.add_rule(
        Rule(
            resource_type=ResourceType.SHELL_EXECUTE,
            pattern="*",
            action=Action.ALLOW
        )
    )

    guard = AgentGuard(policy=policy, enable_detection=False)
    result = guard.check_tool_call(
        "execute_shell",
        {"command": "rm -rf /"}
    )

    assert result.injection_detected is False


def test_guard_unknown_tool_allowed():
    policy = Policy(name="Test Policy")
    guard = AgentGuard(policy=policy, enable_detection=False)
    result = guard.check_tool_call("unknown_tool", {"arg": "value"})

    assert result.allowed is True


def test_guard_custom_tool_mapping():
    policy = Policy(name="Test Policy")
    policy.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="data/*",
            action=Action.ALLOW
        )
    )

    guard = AgentGuard(policy=policy, enable_detection=False)
    guard.add_custom_tool_mapping("custom_reader", ResourceType.FILE_READ)

    result = guard.check_tool_call("custom_reader", {"file": "data/test.csv"})
    assert result.allowed is True


def test_guard_update_policy():
    policy1 = Policy(name="Policy 1")
    policy1.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="*",
            action=Action.DENY
        )
    )

    guard = AgentGuard(policy=policy1, enable_detection=False)
    result1 = guard.check_tool_call("read_file", {"path": "any.txt"})
    assert result1.allowed is False

    policy2 = Policy(name="Policy 2")
    policy2.add_rule(
        Rule(
            resource_type=ResourceType.FILE_READ,
            pattern="*",
            action=Action.ALLOW
        )
    )

    guard.update_policy(policy2)
    result2 = guard.check_tool_call("read_file", {"path": "any.txt"})
    assert result2.allowed is True
