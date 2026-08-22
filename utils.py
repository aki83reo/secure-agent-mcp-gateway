"""
Shared helpers for alert_tools / mcp_server / main.

No LangChain or MCP-client imports here — those live in mcp_client.py so
the MCP server can run without the agent stack.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

KNOWN_BAD_IPS = {
    "45.83.64.1": {"score": 92, "categories": ["botnet", "scanning"]},
    "185.220.101.5": {"score": 88, "categories": ["tor_exit", "abuse"]},
}


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SOC alert triage demo")
    parser.add_argument(
        "--alert",
        default="sample_alert.json",
        help="Path to an alert JSON file, or a raw JSON string (default: sample_alert.json)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help=(
            "Agent path: main → security gateway → mcp_server "
            "(role from --role or GATEWAY_ROLE)"
        ),
    )
    parser.add_argument(
        "--role",
        default=None,
        choices=["viewer", "operator", "admin"],
        help="Gateway role for --mcp (default: GATEWAY_ROLE env)",
    )
    return parser.parse_args()


def read_alert_json(source: str) -> dict:
    """Accepts either a path to a JSON file or a raw JSON string.
    Raises json.JSONDecodeError on malformed JSON syntax — a
    different failure mode from an invalid *alert* (missing fields,
    bad severity), which triage_alert's pydantic validation catches
    downstream, inside triage()."""
    path = Path(source)
    if path.exists():
        logger.info("read_alert_json: loading from file path=%s", path)
        text = path.read_text()
    else:
        logger.info("read_alert_json: parsing raw JSON string (%d chars)", len(source))
        text = source
    alert = json.loads(text)
    logger.info("read_alert_json: parsed alert_id=%s", alert.get("alert_id"))
    return alert


def _mock_reputation(ip: str) -> dict:
    if ip in KNOWN_BAD_IPS:
        info = KNOWN_BAD_IPS[ip]
        result = {
            "ip": ip,
            "score": info["score"],
            "categories": info["categories"],
            "source": "mock-known-bad-list",
        }
        logger.info("reputation: known-bad ip=%s score=%s", ip, result["score"])
        return result
    digest = hashlib.sha256(ip.encode()).hexdigest()
    score = int(digest[:2], 16) % 40
    result = {
        "ip": ip,
        "score": score,
        "categories": [] if score < 30 else ["suspicious"],
        "source": "mock-heuristic",
    }
    logger.info("reputation: heuristic ip=%s score=%s", ip, score)
    return result


def check_ip_reputation(ip: str) -> dict:
    logger.info("check_ip_reputation: ip=%s", ip)
    return _mock_reputation(ip)
