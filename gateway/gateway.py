"""
Security Gateway — an MCP-to-MCP proxy.

Speaks MCP to the agent (as a server) and speaks MCP to the real
backend tool server (as a client, via mcp_connection.connect_to_mcp_server).
Every tools/list and tools/call request passes through here first.

Built against mcp SDK 1.x's decorator-based Server API. The whole
project runs on mcp 1.x because mcp_server.py's FastMCP only exists
in 1.x, and langchain-mcp-adapters hard-requires mcp<2.0.0.

Enforced here (Weekend 1 scope):
  1. Least-privilege tool-list scoping: tools/list only returns tools
     the session's role is allowed to see.
  2. Per-tool authorization: tools/call is rejected for tools not in
     the role's allow-list, even if called directly without ever
     having appeared in tools/list.
  3. JSON-schema validation: call arguments are validated against the
     tool's own declared inputSchema before the call is forwarded.

Error signaling: mcp 1.x's call_tool() decorator silently converts any
raised exception into a generic CallToolResult(isError=True) with no
distinguishable code. So denials and validation failures are returned
directly as CallToolResult(isError=True, ...) with a labeled prefix
(AUTHZ_DENIED: / SCHEMA_INVALID:) — callers check the message content,
not an error code.

Identity model: role is fixed at process launch via GATEWAY_ROLE,
simulating an orchestrator that spawns one gateway session per agent
with an already-authenticated role. The agent never supplies its own
role through a tool call.

Run:
    GATEWAY_ROLE=viewer python -m gateway.gateway
"""

from __future__ import annotations

import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import anyio
from jsonschema import Draft7Validator

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from gateway.policy import Policy
from mcp_connection import connect_to_mcp_server

logger = logging.getLogger(__name__)

POLICY_PATH = Path(__file__).parent / "policy.yaml"


class GatewayContext:
    """Per-session state: the live backend connection plus what this
    session's role is allowed to do. One instance per active
    connection — created fresh by SecurityGateway._lifespan each time
    a session starts, torn down when it ends."""

    def __init__(self, backend_session, policy: Policy, role: str):
        self.backend_session = backend_session
        self.policy = policy
        self.role = role
        self._backend_tools: dict[str, types.Tool] | None = None

    async def backend_tools(self) -> dict[str, types.Tool]:
        """All tools the backend exposes, cached for the session (name -> Tool)."""
        if self._backend_tools is None:
            result = await self.backend_session.list_tools()
            self._backend_tools = {t.name: t for t in result.tools}
            logger.info(
                "gateway: cached backend tools count=%d names=%s",
                len(self._backend_tools),
                sorted(self._backend_tools),
            )
        return self._backend_tools


class SecurityGateway:
    """One instance = one gateway process, serving one fixed role for
    its entire lifetime. Owns the underlying MCP Server, the policy,
    and the two enforcement points (tool-list scoping, tool-call
    authorization + schema validation).

    Usage:
        gateway = SecurityGateway(role="viewer", policy_path=POLICY_PATH)
        await gateway.run()   # blocks, serving over stdio
    """

    def __init__(self, role: str, policy_path: Path):
        self.role = role
        self.policy = Policy.load(policy_path)
        if not self.policy.is_known_role(role):
            raise ValueError(f"'{role}' is not a role defined in {policy_path}")

        logger.info("gateway: starting role=%s policy=%s", role, policy_path)
        self.server: Server = Server(
            name="soc-security-gateway",
            version="0.3.0",
            lifespan=self._lifespan,
        )
        # Register instance methods as handlers. Equivalent to
        # @server.list_tools() / @server.call_tool() decorator syntax,
        # just applied programmatically so the handlers can be real
        # bound methods with access to self.
        self.server.list_tools()(self._handle_list_tools)
        self.server.call_tool(validate_input=False)(self._handle_call_tool)

    # ---- lifecycle: one backend connection per session ----

    @asynccontextmanager
    async def _lifespan(self, _server: Server) -> AsyncIterator[GatewayContext]:
        """Runs once per session: connect to the real backend, hand out
        a GatewayContext for the handlers below to use, disconnect when
        the session ends."""
        logger.info("gateway: lifespan open — connecting to backend")
        async with connect_to_mcp_server() as backend_session:
            yield GatewayContext(
                backend_session=backend_session,
                policy=self.policy,
                role=self.role,
            )
        logger.info("gateway: lifespan close — backend disconnected")

    def _current_context(self) -> GatewayContext:
        return self.server.request_context.lifespan_context

    # ---- enforcement point 1: least-privilege scoping ----

    async def _handle_list_tools(self) -> list[types.Tool]:
        """Return only the tools this role is allowed to see. A viewer
        session never even learns that block_ip or escalate_alert
        exist — this is what makes it least-privilege, not just
        deny-on-call."""
        gctx = self._current_context()
        all_tools = await gctx.backend_tools()
        allowed_names = gctx.policy.allowed_tools_for(gctx.role)
        scoped = [tool for name, tool in all_tools.items() if name in allowed_names]
        logger.info(
            "gateway.list_tools: role=%s visible=%s",
            gctx.role,
            [t.name for t in scoped],
        )
        return scoped

    # ---- enforcement point 2: authorization + schema validation ----

    async def _handle_call_tool(self, tool_name: str, arguments: dict) -> types.CallToolResult:
        """Exists -> authorized -> schema-valid -> forward, in that
        exact order. Authorization is checked before schema validation
        on purpose: an unauthorized caller shouldn't learn anything
        about a tool's argument shape."""
        gctx = self._current_context()
        arguments = arguments or {}
        all_tools = await gctx.backend_tools()

        logger.info(
            "gateway.call_tool: role=%s tool=%s arg_keys=%s",
            gctx.role,
            tool_name,
            list(arguments.keys()),
        )

        if tool_name not in all_tools:
            logger.info("gateway.call_tool: unknown tool=%s", tool_name)
            return self._error(f"unknown tool: {tool_name}")

        if not gctx.policy.is_allowed(gctx.role, tool_name):
            msg = (
                f"AUTHZ_DENIED: role '{gctx.role}' is not authorized "
                f"to call tool '{tool_name}'"
            )
            logger.info("gateway.call_tool: %s", msg)
            return self._error(msg)

        schema = all_tools[tool_name].inputSchema or {"type": "object"}
        errors = sorted(Draft7Validator(schema).iter_errors(arguments), key=lambda e: list(e.path))
        if errors:
            msg = (
                f"SCHEMA_INVALID: argument validation failed for "
                f"'{tool_name}': {errors[0].message}"
            )
            logger.info("gateway.call_tool: %s", msg)
            return self._error(msg)

        logger.info("gateway.call_tool: forwarding tool=%s to backend", tool_name)
        return await gctx.backend_session.call_tool(tool_name, arguments)

    @staticmethod
    def _error(text: str) -> types.CallToolResult:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)],
            isError=True,
        )

    # ---- entry point ----

    async def run(self) -> None:
        init_options = self.server.create_initialization_options()
        logger.info("gateway: serving over stdio role=%s", self.role)
        async with stdio_server() as (read, write):
            await self.server.run(read, write, init_options)


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )

    role = os.environ.get("GATEWAY_ROLE")
    if not role:
        print("GATEWAY_ROLE env var must be set (viewer|operator|admin)", file=sys.stderr)
        sys.exit(1)

    gateway = SecurityGateway(role=role, policy_path=POLICY_PATH)
    await gateway.run()


if __name__ == "__main__":
    anyio.run(main)
