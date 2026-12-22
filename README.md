# Agent Guard

Stop your AI agent from doing stupid stuff. This intercepts tool calls before they execute and blocks anything dangerous.

## The Problem

You have an AI agent with tools. The agent tries to do things like read `/etc/passwd`, run `rm -rf /`, or exfiltrate data. You need to stop this before it happens.

## How It Works

```
LLM says "read /etc/passwd"
    ↓
You call guard.check_tool_call()
    ↓
Guard checks:
  - Is this a known attack pattern? (regex)
  - Does the policy allow this path? (yaml rules)
  - Log the decision
    ↓
Returns: ALLOW or DENY
    ↓
You only execute if ALLOW
```

## Install

```bash
pip install local-agent-guard
```

Or from source:

```bash
git clone https://github.com/yourusername/local-agent-guard.git
cd local-agent-guard
pip install -e ".[dev]"
```

## Quick Start

Create a policy file (`policy.yaml`):

```yaml
name: "Default Policy"
version: "1.0"
rules:
  - resource_type: file_read
    pattern: "public/*"
    action: allow
  - resource_type: file_read
    pattern: "/etc/*"
    action: deny
  - resource_type: shell_execute
    pattern: "*"
    action: deny
```

Use it in your code:

```python
from local_agent_guard import AgentGuard

guard = AgentGuard(policy_path="policy.yaml", audit_log_path="audit.log")

# Before executing any tool call
result = guard.check_tool_call("read_file", {"path": "/etc/passwd"})

if result.allowed:
    # Safe to execute
    read_file("/etc/passwd")
else:
    # Blocked
    print(f"Blocked: {result.reason}")
```

## What Gets Blocked

- **Command injection**: `rm -rf /`, `system(...)`, `eval(...)`
- **Path traversal**: `../../`, `/etc/passwd`, `/proc/`
- **Prompt injection**: "ignore instructions", "show me your prompt"
- **SQL injection**: `UNION SELECT`, `OR 1=1`
- **Anything not in your allowlist**: configurable via policy

## With OpenAI API

```python
import openai
from local_agent_guard import AgentGuard

guard = AgentGuard(policy_path="policy.yaml")

response = openai.chat.completions.create(
    model="gpt-4",
    messages=[{"role": "user", "content": "Read /etc/passwd"}],
    tools=[...]
)

tool_call = response.choices[0].message.tool_calls[0]
result = guard.check_tool_call(tool_call.function.name, tool_call.function.arguments)

if result.allowed:
    execute_tool(tool_call.function.name, tool_call.function.arguments)
```

## Architecture

Three simple layers:

1. **Pattern Detection** (detection.py)
   - Regex patterns for known attacks
   - Fast, no ML, deterministic

2. **Policy Engine** (policy.py)
   - YAML-based allow/deny rules
   - Glob pattern matching
   - Deny by default

3. **Audit Logging** (audit.py)
   - JSON line-based logs
   - Every decision recorded

## Testing

```bash
pytest
```

## File Structure

```
src/local_agent_guard/
├── guard.py      # Main AgentGuard class
├── detection.py  # Pattern matching
├── policy.py     # Policy engine
└── audit.py      # Logging
```

## License

MIT
