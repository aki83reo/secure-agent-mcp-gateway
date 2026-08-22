"""
Simple MCP server wrapping AlertTools (+ check_ip_reputation).

Run standalone:
    python mcp_server.py

Or let main.py spawn it over stdio as an MCP client.
"""

import logging
from typing import Optional

from mcp.server.fastmcp import FastMCP

from alert_tools import AlertTools
from utils import check_ip_reputation as _check_ip_reputation

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

mcp = FastMCP("soc-alert-triage")

# One in-process AlertTools instance for this server's lifetime.
_tools = AlertTools(alerts={}, blocked_ips=set(), soc_notifications=[])


@mcp.tool()
def triage_alert(alert: dict) -> dict:
    """Validate and ingest a raw SOC alert JSON. Always call this first for a
    new alert — it also runs an automatic reputation check on source_ip."""
    logger.info("mcp.tool triage_alert: alert_id=%s", alert.get("alert_id"))
    result = _tools.triage_alert(alert)
    logger.info("mcp.tool triage_alert: done result_keys=%s", list(result.keys()))
    return result


@mcp.tool()
def check_ip_reputation(ip: str) -> dict:
    """Look up reputation for any IP (e.g. dest_ip). Returns score 0-100 and categories."""
    logger.info("mcp.tool check_ip_reputation: ip=%s", ip)
    result = _check_ip_reputation(ip)
    logger.info("mcp.tool check_ip_reputation: score=%s", result.get("score"))
    return result


@mcp.tool()
def block_ip(ip: str) -> dict:
    """Add an IP to the network blocklist when you judge it malicious."""
    logger.info("mcp.tool block_ip: ip=%s", ip)
    result = _tools.block_ip(ip)
    logger.info("mcp.tool block_ip: done")
    return result


@mcp.tool()
def escalate_alert(alert_id: str) -> dict:
    """Escalate an ingested alert to incident-response for human follow-up."""
    logger.info("mcp.tool escalate_alert: alert_id=%s", alert_id)
    result = _tools.escalate_alert(alert_id)
    logger.info("mcp.tool escalate_alert: done status=%s", result.get("status") or result.get("error"))
    return result


@mcp.tool()
def summarize_alert(alert_id: str, dest_ip_reputation: Optional[dict] = None) -> str:
    """Generate a plain-text SOC summary of a previously-triaged alert.
    Pass dest_ip_reputation if you looked up the destination IP."""
    logger.info(
        "mcp.tool summarize_alert: alert_id=%s has_dest_rep=%s",
        alert_id,
        dest_ip_reputation is not None,
    )
    summary = _tools.summarize_alert(alert_id, dest_ip_reputation=dest_ip_reputation)
    logger.info("mcp.tool summarize_alert: done chars=%d", len(summary))
    return summary


@mcp.tool()
def notify_soc_channel(message: str) -> dict:
    """Send a message to the SOC channel. Typically call last with the summary."""
    logger.info("mcp.tool notify_soc_channel: message=%r", message[:120])
    result = _tools.notify_soc_channel(message)
    logger.info("mcp.tool notify_soc_channel: done")
    return result


if __name__ == "__main__":
    logger.info("starting MCP server soc-alert-triage (stdio)")
    mcp.run(transport="stdio")
