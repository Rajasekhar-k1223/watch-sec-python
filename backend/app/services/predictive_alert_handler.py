import json
import asyncio
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from ..db.models import Agent, EventLog, Notification, Tenant
from ..core.notifications import notify_event
from ..services.dispatcher_service import dispatcher
from ..socket_instance import sio


async def handle_deterministic_health_report(
    db: AsyncSession,
    agent_id: str,
    tenant_id: Optional[int],
    health_data: Any,
    source_event: Optional[EventLog] = None,
) -> bool:
    """
    Shared handler for DeterministicSystemHealthReport across HTTP (/events/report)
    and gRPC/Kafka pipelines. Escalates predictive/critical/warning conditions to
    EventLog alerts, in-app Notifications, Socket.IO, email, and webhooks with cooldown.
    """
    if isinstance(health_data, str):
        try:
            health_data = json.loads(health_data)
        except Exception:
            return False

    if not isinstance(health_data, dict):
        return False

    overall_status = str(health_data.get("OverallStatus", "OPTIMAL")).upper()
    failure_prob = float(health_data.get("OverallFailureProbability", 0.0) or 0.0)
    pred_count = int(health_data.get("PredictiveFailureCount", 0) or 0)
    critical_count = int(health_data.get("CriticalCount", 0) or 0)
    warning_count = int(health_data.get("WarningCount", 0) or 0)

    if overall_status in ("PREDICTIVE_FAILURE", "CRITICAL") or failure_prob >= 0.70 or critical_count > 0:
        severity = "Critical"
    elif overall_status == "WARNING" or failure_prob >= 0.40 or warning_count > 0:
        severity = "Warning"
    else:
        return False

    agent = (await db.execute(select(Agent).where(Agent.AgentId == agent_id))).scalars().first()
    if tenant_id is None and agent:
        tenant_id = agent.TenantId
    tenant = (
        (await db.execute(select(Tenant).where(Tenant.Id == tenant_id))).scalars().first()
        if tenant_id is not None
        else None
    )

    hostname = agent.Hostname if (agent and agent.Hostname) else agent_id
    checks = health_data.get("CheckResults") or []
    flagged = [
        f"{c.get('check_id')}: {c.get('check_name')} ({c.get('root_cause', '')})"
        for c in checks
        if isinstance(c, dict) and str(c.get("status", "")).upper() in ("PREDICTIVE_FAILURE", "CRITICAL", "WARNING")
    ]
    flagged_preview = "; ".join(flagged[:3]) if flagged else overall_status
    summary_msg = (
        f"Predictive health alert ({overall_status}, {failure_prob * 100:.1f}% risk) on {hostname}: "
        f"{flagged_preview}"
    )

    now = datetime.utcnow()
    title = (
        f"PREDICTIVE CRASH SHIELD: Imminent Risk on {hostname}"
        if severity == "Critical"
        else f"Predictive Health Warning on {hostname}"
    )

    # Deduplicate alerts per agent + severity over a 30-minute cooldown window
    cooldown_cutoff = now - timedelta(minutes=30)
    existing_notif = (
        await db.execute(
            select(Notification.Id).where(
                Notification.AgentId == agent_id,
                Notification.Type == severity,
                Notification.Title == title,
                Notification.CreatedAt >= cooldown_cutoff,
            ).limit(1)
        )
    ).first()
    if existing_notif:
        return False

    if source_event is not None:
        source_event.Severity = severity
        source_event.Status = "Open"
        source_event.IsAlert = True
    else:
        db.add(
            EventLog(
                AgentId=agent_id,
                TenantId=tenant_id,
                Type="DeterministicSystemHealthReport",
                Details=json.dumps(health_data),
                Severity=severity,
                Status="Open",
                IsAlert=True,
                Timestamp=now,
            )
        )

    db.add(
        Notification(
            TenantId=tenant_id,
            AgentId=agent_id,
            Title=title,
            Message=summary_msg,
            Type=severity,
            IsRead=False,
            CreatedAt=now,
        )
    )
    await db.commit()

    if tenant_id is not None:
        alert_payload = {
            "agentId": agent_id,
            "hostname": hostname,
            "severity": severity,
            "status": overall_status,
            "probability": round(failure_prob, 3),
            "predictiveCount": pred_count,
            "message": summary_msg,
            "timestamp": now.isoformat(),
        }
        await sio.emit("predictive_alert", alert_payload, room=f"tenant_{tenant_id}")
        await sio.emit("notification", alert_payload, room=f"tenant_{tenant_id}")

    if severity == "Critical" and tenant is not None:
        alert_details = {
            "agent_id": agent_id,
            "hostname": hostname,
            "msg": summary_msg,
            "timestamp": now.isoformat(),
            "health_data": health_data,
            "full_details": json.dumps(health_data),
        }
        asyncio.create_task(notify_event(tenant.Id, "SystemHealthWarning", alert_details, db))
        asyncio.create_task(
            dispatcher.dispatch_critical_alert(
                title=f"PREDICTIVE CRASH SHIELD: Imminent System Failure on {hostname}",
                message=summary_msg,
                severity="Critical",
                agent_id=agent_id,
                cluster_name=agent.ClusterName if agent else None,
                webhook_url=tenant.WebhookUrl,
            )
        )

    return True


async def evaluate_heartbeat_disk_pressure(
    db: AsyncSession,
    agent: Agent,
    tenant: Tenant,
    disk_used_pct: float,
    disk_free_gb: float,
    disk_total_gb: float,
) -> bool:
    """
    Evaluates C:/root volume utilization from periodic heartbeats so endpoints
    at >= 90% full (or < 15 GB free) trigger predictive alerts even before gRPC scans arrive.
    """
    if disk_total_gb <= 0:
        return False
    if disk_used_pct < 90.0 and disk_free_gb >= 15.0:
        return False

    is_critical = disk_used_pct >= 95.0 or disk_free_gb < 5.0
    # 90%+ utilization carries >= 0.72 predictive exhaustion risk so escalation runs
    failure_prob = 0.92 if is_critical else (0.72 if disk_used_pct >= 90.0 else 0.45)
    overall_status = "CRITICAL" if is_critical else ("PREDICTIVE_FAILURE" if disk_used_pct >= 90.0 else "WARNING")

    synthetic_health = {
        "EventType": "DeterministicSystemHealthReport",
        "OverallStatus": overall_status,
        "OverallFailureProbability": failure_prob,
        "PredictiveFailureCount": 1 if failure_prob >= 0.70 else 0,
        "CriticalCount": 1 if is_critical else 0,
        "WarningCount": 0 if is_critical else 1,
        "CheckResults": [
            {
                "check_id": "DISK-001",
                "category_name": "Storage & Disk Health",
                "check_name": "Volume Utilization & Free Space Threshold",
                "status": "CRITICAL" if is_critical else "WARNING",
                "probability_of_failure": failure_prob,
                "root_cause": (
                    f"Primary disk at {disk_used_pct:.1f}% capacity "
                    f"({disk_free_gb:.1f} GB free / {disk_total_gb:.1f} GB total)"
                ),
                "remediation": "Auto-cleanup of expired temp/logs active; expand volume or free user data if growth continues",
            }
        ],
    }
    return await handle_deterministic_health_report(
        db=db,
        agent_id=agent.AgentId,
        tenant_id=tenant.Id,
        health_data=synthetic_health,
    )
