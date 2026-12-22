"""
Policy engine - defines what operations are allowed.

Simple YAML-based policy with glob pattern matching.
"""

import fnmatch
from enum import Enum
from pathlib import Path
from typing import List, Optional
import yaml


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    AUDIT_ONLY = "audit_only"


class ResourceType(str, Enum):
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    SHELL_EXECUTE = "shell_execute"
    DATABASE_READ = "database_read"
    DATABASE_WRITE = "database_write"
    NETWORK_REQUEST = "network_request"
    ENV_READ = "env_read"
    ENV_WRITE = "env_write"


class Rule:
    def __init__(self, resource_type: ResourceType, pattern: str, action: Action, description: Optional[str] = None):
        self.resource_type = resource_type
        self.pattern = pattern
        self.action = action
        self.description = description


class Policy:
    def __init__(self, name: str, version: str = "1.0", rules: Optional[List[Rule]] = None):
        self.name = name
        self.version = version
        self.rules = rules or []

    def add_rule(self, rule: Rule) -> None:
        self.rules.append(rule)

    def evaluate(self, resource_type: ResourceType, resource_path: str) -> Action:
        """
        Check if resource access is allowed.
        Deny by default. DENY always wins over ALLOW.
        """
        matching_actions = []

        for rule in self.rules:
            if rule.resource_type == resource_type:
                if fnmatch.fnmatch(resource_path, rule.pattern):
                    matching_actions.append(rule.action)

        if not matching_actions:
            return Action.DENY

        if Action.DENY in matching_actions:
            return Action.DENY

        return matching_actions[0]

    @classmethod
    def from_yaml(cls, path: str | Path) -> "Policy":
        """Load policy from YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        rules = []
        for rule_data in data.get("rules", []):
            rule = Rule(
                resource_type=ResourceType(rule_data["resource_type"]),
                pattern=rule_data["pattern"],
                action=Action(rule_data["action"]),
                description=rule_data.get("description"),
            )
            rules.append(rule)

        return cls(
            name=data["name"],
            version=data.get("version", "1.0"),
            rules=rules,
        )
