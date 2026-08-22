"""
Policy — the rulebook only.

Loads a YAML file into role → set[tool_name]. Answers four questions:
  load / allowed_tools_for / is_allowed / is_known_role

No MCP, no guard, no agent — just dictionary lookup with deny-by-default
for unknown roles.

Prove it alone:
    python -m gateway.policy
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


class Policy:
    def __init__(self, roles: dict[str, set[str]]):
        self._roles = {role: set(tools) for role, tools in roles.items()}
        logger.info(
            "policy: ready roles=%s",
            {role: sorted(tools) for role, tools in self._roles.items()},
        )

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        """Read YAML → {role: set of tool names}.

        Expected shape:
            roles:
              viewer:
                allowed_tools:
                  - check_ip_reputation
        """
        path = Path(path)
        logger.info("policy.load: path=%s", path)
        data = yaml.safe_load(path.read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError(f"policy file must be a mapping, got {type(data).__name__}")

        roles_block = data.get("roles", data)
        if not isinstance(roles_block, dict):
            raise ValueError(f"roles must be a mapping, got {type(roles_block).__name__}")

        roles: dict[str, set[str]] = {}
        for role, body in roles_block.items():
            if body is None:
                tools = []
            elif isinstance(body, dict):
                tools = body.get("allowed_tools") or []
            elif isinstance(body, list):
                # flat fallback: role: [tool, ...]
                tools = body
            else:
                raise ValueError(
                    f"role {role!r}: expected mapping with allowed_tools, got {type(body).__name__}"
                )
            if not isinstance(tools, list):
                raise ValueError(f"role {role!r}: allowed_tools must be a list")
            roles[str(role)] = {str(t) for t in tools}
            logger.info("policy.load: role=%s tools=%s", role, sorted(roles[str(role)]))
        return cls(roles)

    def allowed_tools_for(self, role: str) -> set[str]:
        """What can this role touch? Unknown role → empty set (deny by default)."""
        tools = set(self._roles.get(role, set()))
        if role not in self._roles:
            logger.info("policy.allowed_tools_for: role=%s unknown → deny-all", role)
        else:
            logger.info("policy.allowed_tools_for: role=%s tools=%s", role, sorted(tools))
        return tools

    def is_allowed(self, role: str, tool: str) -> bool:
        """Can this role touch this one specific tool?"""
        allowed = tool in self._roles.get(role, set())
        logger.info(
            "policy.is_allowed: role=%s tool=%s → %s",
            role,
            tool,
            "allow" if allowed else "deny",
        )
        return allowed

    def is_known_role(self, role: str) -> bool:
        """Is this even a real role? (reject typo'd GATEWAY_ROLE at startup)."""
        known = role in self._roles
        logger.info("policy.is_known_role: role=%s → %s", role, known)
        return known


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )

    policy = Policy.load(Path(__file__).with_name("policy.yaml"))

    assert policy.is_known_role("viewer")
    assert policy.is_known_role("operator")
    assert policy.is_known_role("admin")
    assert not policy.is_known_role("intern")

    assert policy.allowed_tools_for("viewer") == {"check_ip_reputation"}
    assert policy.allowed_tools_for("operator") == {
        "check_ip_reputation",
        "triage_alert",
        "summarize_alert",
        "notify_soc_channel",
    }
    assert len(policy.allowed_tools_for("admin")) == 6
    assert policy.allowed_tools_for("ghost") == set()

    assert not policy.is_allowed("viewer", "block_ip")
    assert not policy.is_allowed("operator", "block_ip")
    assert not policy.is_allowed("operator", "escalate_alert")
    assert policy.is_allowed("admin", "block_ip")
    assert policy.is_allowed("admin", "escalate_alert")
    assert policy.is_allowed("viewer", "check_ip_reputation")
    assert not policy.is_allowed("ghost", "check_ip_reputation")

    print("policy ok")
    print(f"  viewer   tools: {sorted(policy.allowed_tools_for('viewer'))}")
    print(f"  operator tools: {sorted(policy.allowed_tools_for('operator'))}")
    print(f"  admin    tools: {sorted(policy.allowed_tools_for('admin'))}")
    print(f"  ghost    tools: {sorted(policy.allowed_tools_for('ghost'))}")
