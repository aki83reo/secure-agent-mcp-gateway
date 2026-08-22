"""
AlertTriage owns triage. Default is deterministic fixed rules via AlertTools.
With use_mcp=True (--mcp), triage() uses create_agent through the security
gateway (main → gateway → mcp_server), all running in parallel for the run.

    python main.py
    python main.py --alert sample_alert.json
    GATEWAY_ROLE=admin python main.py --mcp
    python main.py --mcp --role viewer
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.agents.middleware import ToolCallLimitMiddleware
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from alert_tools import AlertTools
from llm import complete
from prompts import (
    FINDINGS_SUMMARY_SYSTEM,
    FINDINGS_SUMMARY_USER,
    agent_system_prompt,
)
from mcp_client import get_chat_model, open_mcp_session
from utils import (
    check_ip_reputation,
    configure_logging,
    parse_args,
    read_alert_json,
)

load_dotenv()

BLOCK_SCORE_THRESHOLD = 70
ESCALATE_SEVERITIES = {"high", "critical"}

logger = logging.getLogger(__name__)


def _summarize_findings(alert: dict, steps: list, role: str | None) -> str:
    """Always-on local LLM summary of whatever this role collected (not MCP summarize_alert)."""
    logger.info("triage: findings summary agent role=%s steps=%d", role, len(steps))
    return complete(
        FINDINGS_SUMMARY_SYSTEM,
        FINDINGS_SUMMARY_USER.format(
            role=role or "unknown",
            alert_json=json.dumps(alert, indent=2, default=str),
            findings_json=json.dumps(steps, indent=2, default=str),
        ),
    )


async def _readonly_reputation_via_gateway(tools: list, alert: dict, report: dict, role: str | None) -> dict:
    """Viewer-style path: call check_ip_reputation through the gateway only.

    No ReAct agent — limited roles used to loop forever trying to 'finish'
    a triage they cannot perform. A local findings summary still runs after.
    """
    by_name = {t.name: t for t in tools}
    rep = by_name.get("check_ip_reputation")
    if rep is None:
        report["summary"] = "Role has no usable tools for this alert."
        return report

    for label in ("source_ip", "dest_ip"):
        ip = alert.get(label)
        if not ip:
            continue
        logger.info("triage MCP readonly: check_ip_reputation %s=%s", label, ip)
        result = await rep.ainvoke({"ip": ip})
        report["steps"].append({
            "action": "check_ip_reputation",
            "ok": True,
            "label": label,
            "result": result,
        })

    report["summary"] = _summarize_findings(alert, report["steps"], role)
    return report


class AlertTriage:
    """One public entry: triage() — MCP/ReAct or deterministic via if/else."""

    def __init__(self, tools: AlertTools, use_mcp: bool = False, gateway_role: str | None = None):
        self._tools = tools
        self._use_mcp = use_mcp
        self._gateway_role = gateway_role

    def _call_tool(self, name: str, arguments: dict) -> dict:
        logger.info("call_tool: name=%s args_keys=%s", name, list(arguments.keys()))
        fn = getattr(self._tools, name, None)
        if fn is None or not callable(fn):
            return {"ok": False, "detail": f"unknown tool: {name}"}
        try:
            return {"ok": True, "result": fn(**arguments)}
        except Exception as e:  # noqa: BLE001
            logger.exception("call_tool: name=%s failed", name)
            return {"ok": False, "detail": str(e)}

    def triage(self, alert: dict) -> dict:
        alert_id = alert["alert_id"]
        report: dict = {"alert_id": alert_id, "steps": []}

        if self._use_mcp:
            async def _mcp_run() -> dict:
                logger.info(
                    "triage MCP: opening gateway session alert_id=%s role=%s",
                    alert_id,
                    self._gateway_role or os.environ.get("GATEWAY_ROLE"),
                )
                async with open_mcp_session(role=self._gateway_role) as (_session, tools):
                    tool_names = [t.name for t in tools]
                    logger.info("triage MCP: scoped tools=%s", tool_names)

                    # Read-only roles (e.g. viewer) cannot triage — don't start a
                    # ReAct loop that will thrash on the one allowed tool.
                    if "triage_alert" not in tool_names:
                        logger.info(
                            "triage MCP: read-only role=%s — reputation lookups only",
                            self._gateway_role,
                        )
                        return await _readonly_reputation_via_gateway(
                            tools, alert, report, self._gateway_role
                        )

                    agent = create_agent(
                        get_chat_model(),
                        tools,
                        system_prompt=agent_system_prompt(tool_names),
                        middleware=[
                            ToolCallLimitMiddleware(run_limit=12, exit_behavior="end"),
                        ],
                    )
                    logger.info("triage MCP: invoking create_agent")
                    try:
                        result = await agent.ainvoke(
                            {
                                "messages": [
                                    HumanMessage(
                                        content=(
                                            "New alert to investigate with only the tools "
                                            "available to your role:\n\n"
                                            f"{json.dumps(alert, indent=2)}"
                                        )
                                    )
                                ]
                            },
                            config={"recursion_limit": 40},
                        )
                    except Exception as e:  # noqa: BLE001
                        logger.exception("triage MCP: agent failed role=%s", self._gateway_role)
                        report["error"] = str(e)
                        report["summary"] = (
                            f"Agent stopped under role "
                            f"{self._gateway_role!r} with tools {tool_names}: {e}"
                        )
                        return report

                for msg in result["messages"]:
                    if isinstance(msg, AIMessage) and msg.tool_calls:
                        for tc in msg.tool_calls:
                            logger.info(
                                "triage MCP: agent tool_call name=%s",
                                tc.get("name") if isinstance(tc, dict) else getattr(tc, "name", None),
                            )
                    if isinstance(msg, ToolMessage):
                        logger.info("triage MCP: tool result name=%s", msg.name)
                        report["steps"].append({
                            "action": msg.name,
                            "ok": True,
                            "result": msg.content,
                        })

                # Always run the local findings summary (role-agnostic convenience).
                # This is NOT the MCP summarize_alert tool — policy still gates that.
                report["summary"] = _summarize_findings(
                    alert, report["steps"], self._gateway_role
                )

                logger.info(
                    "triage MCP: done alert_id=%s steps=%d has_summary=%s",
                    alert_id,
                    len(report["steps"]),
                    "summary" in report,
                )
                return report

            logger.info("triage: MCP + gateway + create_agent path")
            return asyncio.run(_mcp_run())

        # ---- deterministic fixed-rule path ----
        source_ip = alert["source_ip"]
        dest_ip = alert.get("dest_ip")
        severity = alert.get("severity", "low")
        logger.info("triage: deterministic path alert_id=%s", alert_id)

        triage_step = self._call_tool("triage_alert", {"alert": alert})
        report["steps"].append({"action": "triage_alert", **triage_step})
        if not triage_step["ok"]:
            report["steps"].append({"action": "skipped_followups", "reason": "ingestion failed"})
            return report

        dest_rep: dict | None = None
        if dest_ip:
            dest_rep = check_ip_reputation(dest_ip)
            report["steps"].append({"action": "check_dest_ip_reputation", "ok": True, "result": dest_rep})

        rep_score = triage_step["result"].get("source_ip_reputation", {}).get("score")
        if rep_score is not None and rep_score >= BLOCK_SCORE_THRESHOLD:
            block_step = self._call_tool("block_ip", {"ip": source_ip})
            report["steps"].append({"action": "block_ip", "trigger": f"score={rep_score}", **block_step})

        if severity in ESCALATE_SEVERITIES:
            esc_step = self._call_tool("escalate_alert", {"alert_id": alert_id})
            report["steps"].append({"action": "escalate_alert", "trigger": f"severity={severity}", **esc_step})

        summarize_args: dict = {"alert_id": alert_id}
        if dest_rep is not None:
            summarize_args["dest_ip_reputation"] = dest_rep
        summary_step = self._call_tool("summarize_alert", summarize_args)
        report["steps"].append({"action": "summarize_alert", **summary_step})
        if not summary_step["ok"]:
            report["steps"].append({"action": "skipped_notify", "reason": "summarize_alert failed"})
            return report

        report["summary"] = summary_step["result"]
        notify_step = self._call_tool("notify_soc_channel", {"message": report["summary"]})
        report["steps"].append({"action": "notify_soc_channel", **notify_step})
        return report


if __name__ == "__main__":
    args = parse_args()
    configure_logging(args.log_level)

    gateway_role = args.role or os.environ.get("GATEWAY_ROLE")
    if args.mcp:
        if not gateway_role:
            print(
                "With --mcp, set GATEWAY_ROLE or pass --role (viewer|operator|admin)",
                file=sys.stderr,
            )
            sys.exit(1)
        os.environ["GATEWAY_ROLE"] = gateway_role
        logger.info("main: MCP path via gateway role=%s", gateway_role)

    tools = AlertTools({}, set(), [])
    triager = AlertTriage(tools, use_mcp=args.mcp, gateway_role=gateway_role)
    alert = read_alert_json(args.alert)
    report = triager.triage(alert)
    print(report.get("summary") or json.dumps(report, indent=2, default=str))
