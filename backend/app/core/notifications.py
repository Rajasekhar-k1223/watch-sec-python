import aiohttp # type: ignore
import json # type: ignore
import logging # type: ignore
from datetime import datetime
from typing import List, Optional # type: ignore
from sqlalchemy.ext.asyncio import AsyncSession # type: ignore
from sqlalchemy.future import select # type: ignore
from ..db.models import WebhookSubscription as Webhook # type: ignore

logger = logging.getLogger(__name__)

async def notify_event(tenant_id: int, event_type: str, details: dict, db: Optional[AsyncSession] = None):
    """
    Sends a notification to all enabled webhooks and emails for a tenant.
    """
    try:
        from ..db.session import AsyncSessionLocal # type: ignore
        from ..db.models import Tenant # type: ignore
        from ..services.email_service import email_service # type: ignore
        
        async def _do_notify(session: AsyncSession):
            # 1. Fetch Tenant and Admin Email
            result = await session.execute(select(Tenant).where(Tenant.Id == tenant_id))
            tenant = result.scalar_one_or_none()
            
            if not tenant:
                return

            # 2. Immediate Email Alerts for Critical Events
            critical_events = ["SystemShutdown", "HighThreat", "AgentOffline", "SecurityThreat", "SystemHealthWarning"]
            if event_type in critical_events:
                # Collect recipient email addresses
                recipients = set()
                if tenant.AdminEmail:
                    recipients.add(tenant.AdminEmail.strip())

                # Also fetch any GlobalNotificationConfig email destinations for this tenant
                try:
                    from ..db.models import GlobalNotificationConfig
                    gnc_query = select(GlobalNotificationConfig).where(
                        GlobalNotificationConfig.TenantId == tenant_id,
                        GlobalNotificationConfig.IsEnabled == True
                    )
                    gnc_results = (await session.execute(gnc_query)).scalars().all()
                    for gnc in gnc_results:
                        if (gnc.ChannelType or "").lower() == "email" and gnc.Destination and "@" in gnc.Destination:
                            recipients.add(gnc.Destination.strip())
                except Exception as _e:
                    logger.warning(f"Could not load GlobalNotificationConfigs: {_e}")

                if recipients:
                    subject = f"Monitorix CRITICAL ALERT: {event_type} on {details.get('hostname', 'Unknown Agent')}"
                    
                    # Build structured category & check summary if available
                    health_data = details.get("health_data")
                    category_summaries_html = ""
                    txt_report_lines = [
                        "=" * 70,
                        f"MONITORIX DETAILED CRITICAL ALERT REPORT",
                        "=" * 70,
                        f"Event Type: {event_type}",
                        f"Agent ID: {details.get('agent_id', 'N/A')}",
                        f"Hostname: {details.get('hostname', 'N/A')}",
                        f"Timestamp: {details.get('timestamp', 'N/A')}",
                        f"Summary: {details.get('msg', 'N/A')}",
                        "-" * 70
                    ]

                    if health_data and isinstance(health_data, dict):
                        overall_status = health_data.get("OverallStatus", "N/A")
                        failure_prob = health_data.get("OverallFailureProbability", 0.0)
                        pred_count = health_data.get("PredictiveFailureCount", 0)
                        degraded_count = health_data.get("DegradedCount", 0)
                        optimal_count = health_data.get("OptimalCount", 0)

                        txt_report_lines.extend([
                            "PREDICTIVE ENGINE STATUS:",
                            f"  - Overall Status: {overall_status}",
                            f"  - Failure Probability: {failure_prob * 100:.1f}%",
                            f"  - Predictive Failure Checks: {pred_count}",
                            f"  - Degraded Checks: {degraded_count}",
                            f"  - Optimal Checks: {optimal_count}",
                            "-" * 70,
                            "CATEGORIES & FAILED CHECKS BREAKDOWN:"
                        ])

                        cat_rows = ""
                        for cat in health_data.get("CategorySummaries", []):
                            c_name = cat.get("Category", "Unknown")
                            c_status = cat.get("Status", "OPTIMAL")
                            c_prob = cat.get("CategoryFailureProbability", 0.0)
                            failed_checks = cat.get("FailedChecks", [])
                            failed_str = ", ".join(failed_checks) if failed_checks else "None"

                            txt_report_lines.append(f"  * Category: {c_name}")
                            txt_report_lines.append(f"    Status: {c_status} | Risk Probability: {c_prob * 100:.1f}%")
                            txt_report_lines.append(f"    Failed Checks: {failed_str}")
                            txt_report_lines.append("")

                            status_color = "#dc2626" if c_status in ["CRITICAL", "PREDICTIVE_FAILURE"] else "#f59e0b" if c_status == "DEGRADED" else "#10b981"
                            cat_rows += f"""
                            <tr style="border-bottom: 1px solid #e5e7eb;">
                                <td style="padding: 8px 12px; font-weight: 600;">{c_name}</td>
                                <td style="padding: 8px 12px; color: {status_color}; font-weight: bold;">{c_status}</td>
                                <td style="padding: 8px 12px;">{c_prob * 100:.1f}%</td>
                                <td style="padding: 8px 12px; font-family: monospace; color: #b91c1c;">{failed_str}</td>
                            </tr>
                            """

                        if cat_rows:
                            category_summaries_html = f"""
                            <h3 style="margin-top: 20px; color: #1f2937;">Predictive Health Analysis Breakdown</h3>
                            <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 14px; margin-top: 10px; border: 1px solid #e5e7eb;">
                                <thead style="background-color: #f3f4f6;">
                                    <tr>
                                        <th style="padding: 8px 12px; border-bottom: 2px solid #d1d5db;">Category</th>
                                        <th style="padding: 8px 12px; border-bottom: 2px solid #d1d5db;">Status</th>
                                        <th style="padding: 8px 12px; border-bottom: 2px solid #d1d5db;">Risk</th>
                                        <th style="padding: 8px 12px; border-bottom: 2px solid #d1d5db;">Triggered Checks</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {cat_rows}
                                </tbody>
                            </table>
                            """

                    # Full details raw payload dump
                    full_details_raw = details.get("full_details") or details.get("msg", "")
                    txt_report_lines.extend([
                        "-" * 70,
                        "RAW INCIDENT DETAILS / PAYLOAD:",
                        str(full_details_raw),
                        "=" * 70,
                        "Generated automatically by Monitorix Unified Endpoint Security Platform"
                    ])

                    # Write TXT attachment file
                    attachment_path = None
                    try:
                        import tempfile
                        import os
                        safe_agent = "".join(c for c in details.get('hostname', 'agent') if c.isalnum() or c in ('-', '_'))
                        tmp_file = tempfile.NamedTemporaryFile(
                            mode="w",
                            suffix=f"_{safe_agent}_alert_details.txt",
                            delete=False
                        )
                        tmp_file.write("\n".join(txt_report_lines))
                        tmp_file.close()
                        attachment_path = tmp_file.name
                    except Exception as _fe:
                        logger.warning(f"Could not create alert TXT attachment: {_fe}")

                    # Build raw report text block for in-mail display
                    full_txt_report = "\n".join(txt_report_lines)

                    # Base64 encode for embedded one-click download in all webmail portals
                    import base64
                    b64_report = base64.b64encode(full_txt_report.encode('utf-8')).decode('ascii')
                    download_filename = f"{safe_agent}_alert_details.txt"

                    html_content = f"""
                    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #111827; max-width: 860px; margin: 0 auto; padding: 24px; border: 1px solid #d1d5db; border-radius: 8px; background-color: #ffffff;">
                        <div style="background-color: #fef2f2; border: 1px solid #f87171; border-left: 6px solid #dc2626; padding: 16px 20px; border-radius: 6px; margin-bottom: 24px;">
                            <h2 style="color: #991b1b; margin: 0 0 8px 0; font-size: 22px;">🚨 Monitorix Security &amp; Crash Shield Alert</h2>
                            <p style="margin: 0; color: #7f1d1d; font-size: 15px; font-weight: 600;">{details.get('msg', 'N/A')}</p>
                        </div>
                        
                        <div style="background-color: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 16px; margin-bottom: 24px;">
                            <h3 style="margin: 0 0 12px 0; font-size: 16px; color: #374151;">Incident Summary</h3>
                            <table style="width: 100%; border-collapse: collapse; font-size: 14px;">
                                <tr style="border-bottom: 1px solid #e5e7eb;">
                                    <td style="padding: 8px 0; width: 160px; color: #4b5563; font-weight: 600;">Event Type:</td>
                                    <td style="padding: 8px 0; color: #dc2626; font-weight: bold;">{event_type}</td>
                                </tr>
                                <tr style="border-bottom: 1px solid #e5e7eb;">
                                    <td style="padding: 8px 0; color: #4b5563; font-weight: 600;">Agent ID:</td>
                                    <td style="padding: 8px 0; font-family: monospace; color: #111827;">{details.get('agent_id', 'N/A')}</td>
                                </tr>
                                <tr style="border-bottom: 1px solid #e5e7eb;">
                                    <td style="padding: 8px 0; color: #4b5563; font-weight: 600;">Hostname:</td>
                                    <td style="padding: 8px 0; font-weight: bold; color: #111827;">{details.get('hostname', 'N/A')}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 8px 0; color: #4b5563; font-weight: 600;">Detected Timestamp:</td>
                                    <td style="padding: 8px 0; color: #111827;">{details.get('timestamp', 'N/A')}</td>
                                </tr>
                            </table>
                        </div>

                        {category_summaries_html}

                        <!-- Visual Interactive Attachment Download Card -->
                        <div style="margin-top: 25px; margin-bottom: 25px; padding: 18px 20px; background: linear-gradient(135deg, #f8fafc 0%, #f1f5f9 100%); border: 1.5px solid #cbd5e1; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.04);">
                            <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;">
                                <div style="display: flex; align-items: center; gap: 12px;">
                                    <div style="background-color: #3b82f6; color: white; padding: 10px 14px; border-radius: 8px; font-weight: bold; font-size: 18px;">
                                        📄
                                    </div>
                                    <div>
                                        <div style="font-weight: 700; font-size: 15px; color: #0f172a;">{download_filename}</div>
                                        <div style="font-size: 12px; color: #64748b;">Complete Incident &amp; Diagnostic Telemetry Report &bull; Plain Text (.txt)</div>
                                    </div>
                                </div>
                                <div>
                                    <a href="data:text/plain;charset=utf-8;base64,{b64_report}" download="{download_filename}" style="display: inline-block; background-color: #2563eb; color: #ffffff; text-decoration: none; padding: 10px 20px; border-radius: 6px; font-size: 14px; font-weight: 600; box-shadow: 0 1px 3px rgba(0,0,0,0.1); cursor: pointer;">
                                        ⬇️ Download Report (.txt)
                                    </a>
                                </div>
                            </div>
                        </div>

                        <div style="margin-top: 24px; margin-bottom: 20px;">
                            <h3 style="margin: 0 0 8px 0; font-size: 16px; color: #1f2937;">📄 Complete Telemetry Diagnostic Report Preview</h3>
                            <pre style="background-color: #1e293b; color: #f8fafc; padding: 16px; border-radius: 6px; font-size: 12px; line-height: 1.45; overflow-x: auto; white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; border: 1px solid #0f172a;">{full_txt_report}</pre>
                        </div>

                        <p style="margin-top: 25px; font-size: 12px; color: #9ca3af; text-align: center; border-top: 1px solid #e5e7eb; padding-top: 15px;">
                            Monitorix Unified Autonomous Endpoint Security Platform &bull; Automated Critical Incident Dispatch
                        </p>
                    </div>
                    """
                    import asyncio # type: ignore
                    for recipient in recipients:
                        asyncio.create_task(email_service.send_email(recipient, subject, html_content, attachment_path=attachment_path))

            # 3. Webhook Delivery (WebhookSubscriptions & GlobalNotificationConfigs)
            query = select(Webhook).where(
                Webhook.TenantId == tenant_id,
                Webhook.IsEnabled == True
            )
            result = await session.execute(query)
            webhooks = list(result.scalars().all())

            # Also check GlobalNotificationConfigs for Webhook / Slack / Teams
            try:
                from ..db.models import GlobalNotificationConfig
                gnc_query = select(GlobalNotificationConfig).where(
                    GlobalNotificationConfig.TenantId == tenant_id,
                    GlobalNotificationConfig.IsEnabled == True
                )
                gnc_items = (await session.execute(gnc_query)).scalars().all()
                for gnc in gnc_items:
                    ctype = (gnc.ChannelType or "").lower()
                    if ctype in ("webhook", "slack", "teams") and gnc.Destination and gnc.Destination.startswith("http"):
                        # Synthesize webhook object for dispatch
                        pseudo_wh = type("PseudoWebhook", (), {
                            "Id": f"gnc_{gnc.Id}",
                            "Type": gnc.ChannelType,
                            "WebhookName": gnc.ChannelName or gnc.ChannelType,
                            "TargetUrl": gnc.Destination,
                            "Url": gnc.Destination,
                            "SubscribedEventsJson": "[\"all\"]"
                        })()
                        webhooks.append(pseudo_wh)
            except Exception as _ge:
                logger.warning(f"Error checking GNC webhooks: {_ge}")
            
            for wh in webhooks:
                raw_events = getattr(wh, "SubscribedEventsJson", None) or getattr(wh, "EventsJson", None) or "[]"
                try:
                    events = json.loads(raw_events)
                except Exception:
                    events = ["all"]
                if event_type not in events and "all" not in events:
                    continue
                await send_webhook(wh, event_type, details)

        async with AsyncSessionLocal() as session:
            await _do_notify(session)
            
    except Exception as e:
        logger.error(f"Error in notify_event: {e}")

async def send_webhook(webhook: Webhook, event_type: str, details: dict):
    try:
        payload = format_payload(webhook, event_type, details)
        target_url = getattr(webhook, "TargetUrl", None) or getattr(webhook, "Url", None)
        if not target_url:
            return
        
        async with aiohttp.ClientSession() as session:
            async with session.post(target_url, json=payload, timeout=5) as res:
                if res.status >= 400:
                    logger.error(f"Webhook failed with status {res.status}: {await res.text()}")
                    
    except Exception as e:
        logger.error(f"Failed to send webhook {webhook.Id}: {e}")

def format_payload(webhook: Webhook, event_type: str, details: dict):
    """
    Formats the JSON payload based on webhook type (Slack, Teams, Discord, Generic).
    """
    message = f"🚨 *Monitorix Threat Alert: {event_type.upper()}*"
    agent_id = details.get("agent_id", "Unknown Agent")
    hostname = details.get("hostname", "Unknown")
    summary = details.get("msg", details.get("details", "Security event detected on monitored endpoint."))
    severity = details.get("severity", "High").upper()
    timestamp = details.get("timestamp", datetime.utcnow().isoformat())
    wh_type = (getattr(webhook, "Type", None) or getattr(webhook, "WebhookName", "") or "").lower()
    wh_url = (getattr(webhook, "TargetUrl", None) or getattr(webhook, "Url", "") or "").lower()

    # Determine if Slack
    if "slack" in wh_type or "hooks.slack.com" in wh_url:
        color = "#dc2626" if severity in ("CRITICAL", "HIGH") else "#f59e0b"
        return {
            "text": f"🚨 Monitorix Alert: {event_type} on {hostname}",
            "attachments": [
                {
                    "color": color,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {"type": "plain_text", "text": f"🛡️ Monitorix Security Alert: {event_type}"}
                        },
                        {
                            "type": "section",
                            "fields": [
                                {"type": "mrkdwn", "text": f"*Severity:*\n`{severity}`"},
                                {"type": "mrkdwn", "text": f"*Endpoint Host:*\n*{hostname}*"},
                                {"type": "mrkdwn", "text": f"*Agent ID:*\n`{agent_id}`"},
                                {"type": "mrkdwn", "text": f"*Timestamp:*\n{timestamp}"}
                            ]
                        },
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": f"*Detection Summary:*\n{summary}"}
                        }
                    ]
                }
            ]
        }
    
    # Determine if Teams (Adaptive Card or MessageCard webhook)
    elif "teams" in wh_type or "webhook.office.com" in wh_url or "office365.com" in wh_url:
        theme_color = "DC2626" if severity in ("CRITICAL", "HIGH") else "F59E0B"
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": theme_color,
            "summary": f"Monitorix Alert: {event_type}",
            "sections": [
                {
                    "activityTitle": f"🚨 Monitorix Incident: {event_type}",
                    "activitySubtitle": f"Severity: {severity} | Host: {hostname}",
                    "facts": [
                        {"name": "Agent ID", "value": str(agent_id)},
                        {"name": "Hostname", "value": str(hostname)},
                        {"name": "Severity", "value": str(severity)},
                        {"name": "Summary", "value": str(summary)},
                        {"name": "Timestamp", "value": str(timestamp)}
                    ],
                    "markdown": True
                }
            ]
        }

    elif "discord" in wh_type or "discord.com" in wh_url:
        return {
            "content": f"{message}\n**Severity:** {severity}\n**Agent:** {agent_id}\n**Hostname:** {hostname}\n**Reason:** {summary}"
        }
    else: # Generic JSON webhook
        return {
            "event": event_type,
            "severity": severity,
            "timestamp": timestamp,
            "agent": agent_id,
            "hostname": hostname,
            "data": details
        }
