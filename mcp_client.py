"""
MCP client + LangChain helpers used only by main.py --mcp path.

Kept separate from utils.py so mcp_server / alert_tools do not require
langchain_mcp_adapters or langchain_openai at import time.

Process graph for --mcp (all live in parallel for the triage run):

    main.py (agent / MCP client)
        └─ stdio → gateway.gateway  (policy proxy / MCP server + client)
              └─ stdio → mcp_server (real tools)
"""

from __future__ import annotations

import logging
import os
import sys
from contextlib import asynccontextmanager

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from langchain_mcp_adapters.tools import load_mcp_tools
from langchain_openai import ChatOpenAI

from llm import get_model

logger = logging.getLogger(__name__)


def get_chat_model(*, temperature: float = 0) -> ChatOpenAI:
    """LangChain ChatOpenAI configured from LLM_MODEL / LLM_API_KEY."""
    return ChatOpenAI(
        model=get_model(),
        temperature=temperature,
        api_key=os.environ.get("LLM_API_KEY"),
    )


@asynccontextmanager
async def open_mcp_session(cwd: str | None = None, role: str | None = None):
    """Start the security gateway over stdio; yield (session, langchain_tools).

    The gateway process itself spawns mcp_server, so three processes run
    together: main (client), gateway, and backend.
    """
    root = cwd or os.path.dirname(os.path.abspath(__file__))
    gateway_role = role or os.environ.get("GATEWAY_ROLE")
    if not gateway_role:
        raise RuntimeError(
            "GATEWAY_ROLE must be set (viewer|operator|admin) when using --mcp"
        )

    env = os.environ.copy()
    env["GATEWAY_ROLE"] = gateway_role

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "gateway.gateway"],
        cwd=root,
        env=env,
    )
    logger.info(
        "open_mcp_session: spawning gateway.gateway role=%s (backend mcp_server via gateway)",
        gateway_role,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await load_mcp_tools(session)
            logger.info(
                "open_mcp_session: gateway ready role=%s tools=%s",
                gateway_role,
                [t.name for t in tools],
            )
            yield session, tools
