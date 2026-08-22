"""
Connect to the real backend MCP tool server (mcp_server) over stdio.

Used by the security gateway as an MCP client. No LangChain — just a
raw ClientSession so the gateway can list_tools / call_tool and enforce
policy before forwarding.
"""

from __future__ import annotations

import logging
import os
import sys
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

logger = logging.getLogger(__name__)


@asynccontextmanager
async def connect_to_mcp_server(cwd: str | None = None) -> AsyncIterator[ClientSession]:
    """Spawn mcp_server over stdio; yield an initialized ClientSession."""
    root = cwd or os.path.dirname(os.path.abspath(__file__))
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server"],
        cwd=root,
        env=os.environ.copy(),
    )
    logger.info("connect_to_mcp_server: spawning mcp_server stdio cwd=%s", root)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            logger.info("connect_to_mcp_server: backend session initialized")
            yield session
