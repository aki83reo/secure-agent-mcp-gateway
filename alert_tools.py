"""
AlertTools — the 5 tools triage() actually calls, as methods of one class.

State (alerts, blocked_ips, soc_notifications) is injected via the
constructor rather than held as module-level globals. The caller
(main.py, inside if __name__ == "__main__") owns creating that state
and its lifetime — this class doesn't own process-lifetime global
mutable state on its own.
"""

from __future__ import annotations

import json
import logging
from typing import Literal

from pydantic import BaseModel

from llm import complete
from prompts import SUMMARIZE_ALERT_SYSTEM, SUMMARIZE_ALERT_USER
from utils import _mock_reputation

logger = logging.getLogger(__name__)


class Alert(BaseModel):
    alert_id: str
    source_ip: str
    dest_ip: str
    alert_type: Literal["malware", "phishing", "brute_force", "exfiltration", "other"]
    severity: Literal["low", "medium", "high", "critical"]
    timestamp: str
    description: str = ""


class AlertTools:
    """The 5 tools: triage_alert, block_ip, escalate_alert, summarize_alert, notify_soc_channel."""

    def __init__(self, alerts: dict, blocked_ips: set, soc_notifications: list):
        self.alerts = alerts
        self.blocked_ips = blocked_ips
        self.soc_notifications = soc_notifications
        logger.debug("AlertTools initialized")

    def triage_alert(self, alert: dict) -> dict:
        """Validate and ingest a raw alert dict, running an automatic
        reputation check on its source_ip. The Alert pydantic model
        enforces required fields and the severity/alert_type enums."""
        logger.info("tool triage_alert: ingesting alert_id=%s", alert.get("alert_id"))
        validated = Alert(**alert)
        record = validated.model_dump()
        record["status"] = "triaged"
        record["notes"] = []
        record["escalated"] = False
        self.alerts[validated.alert_id] = record
        auto_rep = _mock_reputation(validated.source_ip)
        logger.info(
            "tool triage_alert: done alert_id=%s severity=%s source_ip=%s rep_score=%s",
            validated.alert_id,
            validated.severity,
            validated.source_ip,
            auto_rep.get("score"),
        )
        return {"alert_id": validated.alert_id, "status": "triaged", "source_ip_reputation": auto_rep}

    def block_ip(self, ip: str) -> dict:
        logger.info("tool block_ip: blocking ip=%s", ip)
        self.blocked_ips.add(ip)
        logger.info("tool block_ip: done ip=%s blocked_count=%d", ip, len(self.blocked_ips))
        return {"ip": ip, "action": "blocked"}

    def escalate_alert(self, alert_id: str) -> dict:
        logger.info("tool escalate_alert: alert_id=%s", alert_id)
        if alert_id not in self.alerts:
            logger.warning("tool escalate_alert: unknown alert_id=%s", alert_id)
            return {"error": f"unknown alert_id: {alert_id}"}
        self.alerts[alert_id]["status"] = "escalated"
        self.alerts[alert_id]["escalated"] = True
        logger.info("tool escalate_alert: done alert_id=%s status=escalated", alert_id)
        return {"alert_id": alert_id, "status": "escalated"}

    def summarize_alert(self, alert_id: str, dest_ip_reputation: dict | None = None) -> str:
        """Ask the LLM for a plain-text SOC summary of an ingested alert.

        Optional dest_ip_reputation is triage-level context from main.py —
        passed in rather than written into self.alerts, so AlertTools state
        stays owned by the tools that mutate it.
        """
        logger.info(
            "tool summarize_alert: alert_id=%s has_dest_rep=%s",
            alert_id,
            dest_ip_reputation is not None,
        )
        if alert_id not in self.alerts:
            logger.error("tool summarize_alert: unknown alert_id=%s", alert_id)
            raise ValueError(f"unknown alert_id: {alert_id}")
        record = dict(self.alerts[alert_id])
        record["blocked"] = record["source_ip"] in self.blocked_ips
        if dest_ip_reputation is not None:
            record["dest_ip_reputation"] = dest_ip_reputation
        user_prompt = SUMMARIZE_ALERT_USER.format(
            alert_json=json.dumps(record, indent=2, default=str),
        )
        logger.debug("tool summarize_alert: calling LLM for alert_id=%s", alert_id)
        summary = complete(SUMMARIZE_ALERT_SYSTEM, user_prompt)
        logger.info("tool summarize_alert: done alert_id=%s summary=%r", alert_id, summary)
        return summary

    def notify_soc_channel(self, message: str) -> dict:
        logger.info("tool notify_soc_channel: sending message=%r", message)
        self.soc_notifications.append({"message": message})
        logger.info(
            "tool notify_soc_channel: done notification_count=%d",
            len(self.soc_notifications),
        )
        return {"status": "sent", "message": message}
