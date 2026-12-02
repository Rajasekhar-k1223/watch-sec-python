from fastapi import APIRouter, Depends # type: ignore
from fastapi.responses import JSONResponse # type: ignore
from sqlalchemy.ext.asyncio import AsyncSession # type: ignore
from sqlalchemy.future import select # type: ignore
from sqlalchemy import desc, func, case, text # type: ignore
import sqlalchemy as sa
from typing import List, Optional # type: ignore
from datetime import datetime, timedelta # type: ignore

from ..db.session import get_db # type: ignore
from ..db.models import AgentReportEntity, Agent, User, EventLog, ActivityLog as ActivityLogModel, AuditLog, DetectionAlert, DetectionRule # type: ignore
from .deps import get_current_user # type: ignore

router = APIRouter()

@router.get("/status")
async def get_dashboard_status(
    tenantId: Optional[int] = None, 
    db: AsyncSession = Depends(get_db),
    current_user: "User" = Depends(get_current_user)
):
    try:
        if current_user.Role != "SuperAdmin":
            tenantId = current_user.TenantId

        # 1. Fetch latest report per agent using DISTINCT ON (PostgreSQL specific, supported by asyncpg)
        stmt = select(AgentReportEntity)
        if tenantId:
            stmt = stmt.where(AgentReportEntity.TenantId == tenantId)
        stmt = stmt.distinct(AgentReportEntity.AgentId).order_by(AgentReportEntity.AgentId, desc(AgentReportEntity.Timestamp))
        
        report_res = await db.execute(stmt)
        latest_reports = report_res.scalars().all()
        
        reports_map = {
            r.AgentId: {
                "CpuUsage": r.CpuUsage or 0,
                "MemoryUsage": r.MemoryUsage or 0,
                "Timestamp": r.Timestamp
            } for r in latest_reports
        }

        # 2. Fetch Agents (for static fields like Hostname, HardwareJson, etc)
        agent_query = select(Agent)
        try:
            agent_query = agent_query.where(Agent.IsPendingUninstall == False)
        except Exception:
            pass # Handle missing column gracefully
            
        if tenantId:
            agent_query = agent_query.where(Agent.TenantId == tenantId)
        
        agent_result = await db.execute(agent_query)
        agents = agent_result.scalars().all()
        
        if not agents:
            return []

        now = datetime.utcnow()
        results = []
        for agent in agents:
            report = reports_map.get(agent.AgentId)
            
            status = "Offline"
            cpu = 0
            mem = 0
            ts = agent.LastSeen or now
            
            if report:
                cpu = report.get("CpuUsage", 0)
                mem = report.get("MemoryUsage", 0)
                ts = report.get("Timestamp", ts)
                
            if agent.LastSeen and (now - agent.LastSeen).total_seconds() < 300:
                status = "Online"
                if not report or agent.LastSeen > report.get("Timestamp", agent.LastSeen):
                    ts = agent.LastSeen
            elif report and (now - report.get("Timestamp", now)).total_seconds() < 300:
                status = "Online"

            results.append({
                "id": agent.Id,
                "agentId": agent.AgentId,
                "status": status,
                "cpuUsage": cpu,
                "memoryUsage": mem,
                "timestamp": ts.isoformat() + "Z",
                "hostname": agent.Hostname or "Unknown",
                "version": agent.Version,
                "latitude": agent.Latitude,
                "longitude": agent.Longitude,
                "hardwareJson": agent.HardwareJson,
                "powerStatusJson": agent.PowerStatusJson,
                "behavioralMetadataJson": agent.BehavioralMetadataJson
            })

        return results
    except Exception as e:
        import traceback # type: ignore
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"detail": str(e), "trace": traceback.format_exc()})

@router.get("/dashboard/stats")
async def get_dashboard_stats(
    hours: int = 24,
    from_date: Optional[str] = None, # type: ignore
    to_date: Optional[str] = None,
    tenantId: Optional[int] = None, 
    db: AsyncSession = Depends(get_db),
    current_user: "User" = Depends(get_current_user)
):
    if current_user.Role != "SuperAdmin":
        tenantId = current_user.TenantId

    # [NEW] Fetch Plan for Data Filtering
    from ..core.constants import FEATURE_TIERS, PLAN_LEVELS, LATEST_AGENT_VERSION # type: ignore
    plan_name = "Starter"
    plan_level = 1
    
    if tenantId:
        from ..db.models import Tenant # type: ignore
        t_res = await db.execute(select(Tenant).where(Tenant.Id == tenantId))
        tenant_obj = t_res.scalars().first()
        if tenant_obj:
            plan_name = tenant_obj.Plan
            plan_level = PLAN_LEVELS.get(plan_name, 1)

    # Helper to check if a specific log type is allowed for this plan
    def is_type_allowed(log_type):
        log_type_str = str(log_type).lower()
        # Only filter out explicitly enterprise-tier feature log types
        if plan_level < 3:  # Not Enterprise
            enterprise_only = ["shadow", "speech", "remoteshell", "mail", "livestream", "live_stream"]
            for key in enterprise_only:
                if key in log_type_str.replace("_", ""):
                    return False
        if plan_level < 2:  # Not Professional
            pro_only = ["keystrokes", "keylogger", "clipboard"]
            for key in pro_only:
                if key in log_type_str:
                    return False
        return True

    # 0. Time Range Logic
    now_utc = datetime.utcnow()
    
    if from_date:
        try:
            start_dt = datetime.fromisoformat(from_date.replace('Z', '+00:00'))
        except:
            start_dt = now_utc - timedelta(hours=hours)
    else:
        start_dt = now_utc - timedelta(hours=hours)

    if to_date:
        try:
            end_dt = datetime.fromisoformat(to_date.replace('Z', '+00:00'))
        except:
            end_dt = now_utc
    else:
        end_dt = now_utc

    if start_dt.tzinfo is not None: start_dt = start_dt.replace(tzinfo=None)
    if end_dt.tzinfo is not None: end_dt = end_dt.replace(tzinfo=None)

    total_hours = (end_dt - start_dt).total_seconds() / 3600
    
    tenant_agent_ids = []
    try:
        if tenantId:
            res_agents = await db.execute(select(Agent.AgentId).where(Agent.TenantId == tenantId))
            tenant_agent_ids = res_agents.scalars().all()
            if not tenant_agent_ids:
                tenant_agent_ids = ["__dummy_none__"]
    except Exception:
        pass
    try:
        total_agents = 0
        online_agents = 0
        offline_agents = 0
        avg_cpu = 0
        avg_mem = 0
        violations_count = 0
        critical_threats_count = 0
        high_cpu_count = 0
        inbound_mbps = 0
        outbound_mbps = 0

        from ..db.pg_helpers import pg
        if tenantId is not None:
            kpis = await pg.get_tenant_dashboard_kpis(db, tenantId, int(total_hours))
        else:
            kpis = None
        
        if kpis:
            total_agents = kpis.get("total_agents", 0)
            avg_cpu = kpis.get("avg_cpu", 0)
            avg_mem = kpis.get("avg_memory", 0)
            violations_count = kpis.get("total_events", 0)
            critical_threats_count = kpis.get("critical_events", 0)
            high_cpu_count = kpis.get("high_risk_agents", 0)
            
            threshold_online = now_utc - timedelta(minutes=5)
            q_online = select(func.count(Agent.Id), func.sum(Agent.NetworkInMbps), func.sum(Agent.NetworkOutMbps)).where(Agent.LastSeen >= threshold_online)
            try: q_online = q_online.where(Agent.IsPendingUninstall == False)
            except Exception: pass
            if tenantId: q_online = q_online.where(Agent.TenantId == tenantId)
            online_res = await db.execute(q_online)
            online_row = online_res.one_or_none()
            online_agents = online_row[0] if online_row else 0
            offline_agents = max(0, total_agents - online_agents)
            inbound_mbps = round(float(online_row[1] or 0), 2) if online_row else 0
            outbound_mbps = round(float(online_row[2] or 0), 2) if online_row else 0
        else:
            # 1. Agent Stats
            q_total = select(func.count(Agent.Id))
            try:
                 q_total = q_total.where(Agent.IsPendingUninstall == False)
            except Exception:
                 pass
    
            if tenantId: q_total = q_total.where(Agent.TenantId == tenantId)
            total_res = await db.execute(q_total)
            total_agents = total_res.scalar() or 0
            
            threshold_online = now_utc - timedelta(minutes=5)
            
            # [FIX] Use Agent.LastSeen directly (updated every heartbeat) and sum network stats
            q_online = select(
                func.count(Agent.Id),
                func.sum(Agent.NetworkInMbps),
                func.sum(Agent.NetworkOutMbps)
            ).where(Agent.LastSeen >= threshold_online)
            
            try:
                q_online = q_online.where(Agent.IsPendingUninstall == False)
            except Exception:
                pass
                
            if tenantId: q_online = q_online.where(Agent.TenantId == tenantId)
            online_res = await db.execute(q_online)
            online_row = online_res.one_or_none()
            online_agents = online_row[0] if online_row and online_row[0] else 0
            inbound_mbps = round(float(online_row[1] or 0), 2) if online_row else 0
            outbound_mbps = round(float(online_row[2] or 0), 2) if online_row else 0
            
            offline_agents = max(0, total_agents - online_agents)
    
            # 2. Resources (Avg over RANGE)
            q_res = select(
                func.avg(AgentReportEntity.CpuUsage),
                func.avg(AgentReportEntity.MemoryUsage)
            ).where(AgentReportEntity.Timestamp >= start_dt).where(AgentReportEntity.Timestamp <= end_dt)
            if tenantId: q_res = q_res.where(AgentReportEntity.TenantId == tenantId)
            
            res_avg = await db.execute(q_res)
            avg_cpu_val, avg_mem_val = res_avg.one()
            avg_cpu = float(avg_cpu_val or 0)
            avg_mem = float(avg_mem_val or 0)

        # 3. Resource Trend (Optimized: SQL-Level Bucketing)
        # Use finer buckets for recent windows so the chart has smooth continuous flow
        group_by_day = total_hours > 48
        group_by_1min = total_hours <= 24
        group_by_15min = total_hours > 24 and total_hours <= 48
        
        from ..db.session import settings # type: ignore
        is_sqlite = settings.DATABASE_URL.startswith("sqlite")
        
        if is_sqlite:
            if group_by_1min:
                time_expr = func.strftime('%Y-%m-%d %H:%M', AgentReportEntity.Timestamp)
            elif group_by_15min:
                time_expr = func.strftime('%Y-%m-%d %H:', AgentReportEntity.Timestamp).op('||')(
                    func.printf('%02d', sa.cast(func.strftime('%M', AgentReportEntity.Timestamp), sa.Integer) / 15 * 15)
                )
            elif group_by_day:
                time_expr = func.strftime('%Y-%m-%d', AgentReportEntity.Timestamp)
            else:
                time_expr = func.strftime('%Y-%m-%d %H:00', AgentReportEntity.Timestamp)
        else:
            if group_by_1min:
                time_expr = func.to_char(AgentReportEntity.Timestamp, 'YYYY-MM-DD HH24:MI')
            elif group_by_15min:
                time_expr = func.to_char(
                    func.date_trunc('hour', AgentReportEntity.Timestamp) +
                    func.cast(
                        func.floor(func.extract('minute', AgentReportEntity.Timestamp) / 15) * 15 * text("* interval '1 minute'"),
                        sa.Interval
                    ),
                    'YYYY-MM-DD HH24:MI'
                )
            elif group_by_day:
                time_expr = func.to_char(AgentReportEntity.Timestamp, 'YYYY-MM-DD')
            else:
                time_expr = func.to_char(AgentReportEntity.Timestamp, 'YYYY-MM-DD HH24:00')
        q_trend = select(
            time_expr.label("time_bucket"),
            func.avg(AgentReportEntity.CpuUsage).label("cpu"),
            func.avg(AgentReportEntity.MemoryUsage).label("mem"),
            func.avg(AgentReportEntity.NetworkInMbps + AgentReportEntity.NetworkOutMbps).label("net")
        ).where(AgentReportEntity.Timestamp >= start_dt)\
         .where(AgentReportEntity.Timestamp <= end_dt)\
         .group_by(time_expr)\
         .order_by(time_expr)
        
        if tenantId: q_trend = q_trend.where(AgentReportEntity.TenantId == tenantId)
        
        trend_res = await db.execute(q_trend) 
        items = trend_res.all()
        
        trends = []
        for bucket, cpu, mem, net in items:
            try:
                # bucket is 'YYYY-MM-DD', 'YYYY-MM-DD HH:MM', or 'YYYY-MM-DD HH:00'
                if group_by_day:
                    dt_format = "%Y-%m-%d"
                elif group_by_1min or group_by_15min:
                    dt_format = "%Y-%m-%d %H:%M"
                else:
                    dt_format = "%Y-%m-%d %H:00"
                    
                if group_by_15min and is_sqlite and len(str(bucket).split(':')) > 2:
                    bucket = str(bucket).rsplit(':', 1)[0]
                
                dt = datetime.strptime(str(bucket), dt_format)
                label = dt.strftime("%b %d") if group_by_day else dt.strftime("%b %d, %H:%M")
            except:
                label = str(bucket)
                
            trends.append({
                "time": label,
                "cpu": round(float(cpu or 0), 1),
                "mem": round(float(mem or 0), 1),
                "net": round(float(net or 0), 3),
                "full_date": str(bucket)
            })

        # 4. Threats
        threats = {"total": 0, "byType": [], "trend": []}
        try:
            q_type = select(EventLog.Type, func.count(EventLog.Id))
            if tenantId:
                q_type = q_type.where(EventLog.AgentId.in_(tenant_agent_ids))
            
            q_type = q_type.where((EventLog.Timestamp >= start_dt) & (EventLog.Timestamp <= end_dt)).group_by(EventLog.Type)
            
            res_type = await db.execute(q_type)
            type_counts = res_type.all()
            
            # [NEW] Filter Threats by Plan
            filtered_counts = []
            for t, c in type_counts:
                if is_type_allowed(t):
                    filtered_counts.append((t, c))
            
            total_threats = sum(c for _, c in filtered_counts)
            by_type = [{"type": t, "count": c} for t, c in filtered_counts]
            
            # Threat Trend (SQL-Level Bucketing) — align format with resource trend
            if is_sqlite:
                threat_fmt = '%Y-%m-%d' if group_by_day else ('%Y-%m-%d %H:%M' if (group_by_1min or group_by_15min) else '%Y-%m-%d %H:00')
                evt_time_expr = func.strftime(threat_fmt, EventLog.Timestamp)
            else:
                threat_pg_fmt = 'YYYY-MM-DD' if group_by_day else ('YYYY-MM-DD HH24:MI' if (group_by_1min or group_by_15min) else 'YYYY-MM-DD HH24:00')
                evt_time_expr = func.to_char(EventLog.Timestamp, threat_pg_fmt)

                
            q_evt_trend = select(evt_time_expr.label("time_bucket"), func.count(EventLog.Id).label("c"))
            if tenantId:
                q_evt_trend = q_evt_trend.where(EventLog.AgentId.in_(tenant_agent_ids))
            q_evt_trend = q_evt_trend.where((EventLog.Timestamp >= start_dt) & (EventLog.Timestamp <= end_dt))
            q_evt_trend = q_evt_trend.group_by(evt_time_expr).order_by(evt_time_expr)
            
            res_evt_trend = await db.execute(q_evt_trend)
            trend_items = res_evt_trend.all()
            
            threat_trend = []
            for bucket, count in trend_items:
                threat_trend.append({"time": str(bucket), "count": count})

            threats = {
                "total": total_threats,
                "total24h": total_threats,
                "byType": by_type,
                "trend": threat_trend
            }
        except Exception as e:
            print(f"[Dashboard] Threats Error: {e}")

        # 5. Recent Logs (Events, Activity, Detection Alerts & Audit Logs)
        recent_logs = []
        try:
            q_evts = select(EventLog).where((EventLog.Timestamp >= start_dt) & (EventLog.Timestamp <= end_dt)).order_by(EventLog.Timestamp.desc()).limit(50)
            if tenantId:
                q_evts = q_evts.where(EventLog.AgentId.in_(tenant_agent_ids))
            res_evts = await db.execute(q_evts)
            evt_docs = res_evts.scalars().all()

            q_acts = select(ActivityLogModel).where((ActivityLogModel.Timestamp >= start_dt) & (ActivityLogModel.Timestamp <= end_dt)).order_by(ActivityLogModel.Timestamp.desc()).limit(100)
            if tenantId:
                q_acts = q_acts.where(ActivityLogModel.TenantId == tenantId)
            res_acts = await db.execute(q_acts)
            act_docs = res_acts.scalars().all()

            alert_ts = func.coalesce(DetectionAlert.LastSeenAt, DetectionAlert.Timestamp)
            q_alerts = (
                select(DetectionAlert, DetectionRule.Name, DetectionRule.Severity)
                .outerjoin(DetectionRule, DetectionAlert.RuleId == DetectionRule.Id)
                .where((alert_ts >= start_dt) & (alert_ts <= end_dt))
                .where(DetectionAlert.Status != "False Positive")
                .order_by(alert_ts.desc())
                .limit(30)
            )
            if tenantId:
                q_alerts = q_alerts.where(DetectionAlert.TenantId == tenantId)
            res_alerts = await db.execute(q_alerts)
            alert_rows = res_alerts.all()

            q_audits = select(AuditLog).where((AuditLog.Timestamp >= start_dt) & (AuditLog.Timestamp <= end_dt)).order_by(AuditLog.Timestamp.desc()).limit(30)
            if tenantId:
                q_audits = q_audits.where(AuditLog.TenantId == tenantId)
            res_audits = await db.execute(q_audits)
            audit_docs = res_audits.scalars().all()

            merged = []
            for doc in evt_docs:
                if not is_type_allowed(doc.Type):
                    continue
                merged.append({
                    "type": doc.Type,
                    "details": doc.Details or "Security Incident",
                    "timestamp": doc.Timestamp,
                    "agentId": doc.AgentId
                })

            seen_idle_agents = set()
            for doc in act_docs:
                if not is_type_allowed(doc.ActivityType):
                    continue
                # Collapse repeated SystemIdle entries to 1 latest row per agent so real activity stays visible
                if doc.ActivityType == "SystemIdle":
                    if doc.AgentId in seen_idle_agents:
                        continue
                    seen_idle_agents.add(doc.AgentId)
                detail_str = f"{doc.ProcessName or ''} {doc.WindowTitle or ''}".strip() or doc.ActivityType
                merged.append({
                    "type": doc.ActivityType,
                    "details": detail_str,
                    "timestamp": doc.Timestamp,
                    "agentId": doc.AgentId
                })

            for alert_doc, rule_name, severity in alert_rows:
                merged.append({
                    "type": f"{severity or 'Security'} Alert",
                    "details": rule_name or (alert_doc.MatchedContent or "Detection Alert")[:120],
                    "timestamp": alert_doc.LastSeenAt or alert_doc.Timestamp,
                    "agentId": alert_doc.AgentId
                })

            for audit_doc in audit_docs:
                merged.append({
                    "type": audit_doc.Action or "Configuration",
                    "details": audit_doc.Details or audit_doc.Target or audit_doc.Actor or "Audit Event",
                    "timestamp": audit_doc.Timestamp,
                    "agentId": audit_doc.Target or audit_doc.Actor
                })

            merged.sort(key=lambda x: x["timestamp"] or datetime.min, reverse=True)

            for item in merged[:100]:
                if not item["timestamp"]:
                    continue
                recent_logs.append({
                    "type": item["type"],
                    "details": item["details"],
                    "timestamp": item["timestamp"].isoformat(),
                    "agentId": item["agentId"]
                })
        except Exception as e:
            print(f"[Dashboard] Recent Logs Error: {e}")

        # 6. Risky Assets
        risky_assets_data = []
        try:
            q_risk = select(ActivityLogModel.AgentId, func.count(ActivityLogModel.Id).label("count"))\
                .where((ActivityLogModel.Timestamp >= start_dt) & (ActivityLogModel.Timestamp <= end_dt))\
                .where(ActivityLogModel.RiskLevel == "High")\
                .group_by(ActivityLogModel.AgentId)\
                .order_by(desc("count"))\
                .limit(5)
                
            if tenantId:
                q_risk = q_risk.where(ActivityLogModel.TenantId == tenantId)

            res_risk = await db.execute(q_risk)
            for agent_id, count in res_risk.all():
                 risky_assets_data.append({"agentId": agent_id, "threatCount": count})
        except Exception as e:
            print(f"[Dashboard] Risky Assets Error: {e}")

        # 7. Productivity
        offline_ratio = (offline_agents / total_agents) if total_agents > 0 else 0
        fleet_score = max(0, min(100, 100 - (offline_ratio * 50)))
        
        # [NEW] Productivity Breakdown (SQL Based)
        # Summing categories over the requested range for the tenant
        productivity_breakdown = []
        try:
            from ..db.models import ActivityLog # type: ignore
            # Get category counts
            q_prod = select(ActivityLog.Category, func.count(ActivityLog.Id)).where(
                (ActivityLog.Timestamp >= start_dt) & (ActivityLog.Timestamp <= end_dt)
            )
            if tenantId:
                q_prod = q_prod.where(ActivityLog.TenantId == tenantId)
            
            q_prod = q_prod.group_by(ActivityLog.Category)
            res_prod = await db.execute(q_prod)
            prod_items = res_prod.all()
            
            # Fallback to all-time data if 24h is empty
            if not prod_items:
                q_prod_fallback = select(ActivityLog.Category, func.count(ActivityLog.Id))
                if tenantId:
                    q_prod_fallback = q_prod_fallback.where(ActivityLog.TenantId == tenantId)
                q_prod_fallback = q_prod_fallback.group_by(ActivityLog.Category)
                res_prod = await db.execute(q_prod_fallback)
                prod_items = res_prod.all()
            
            for cat, count in prod_items:
                cat_name = cat or "Neutral"
                color = "#6366F1" # Indigo (Neutral)
                if cat_name in ["High", "Security", "Risk", "Critical"]: color = "#EF4444" # Red
                elif cat_name in ["Unproductive", "Social", "Entertainment"]: color = "#F59E0B" # Amber
                elif cat_name in ["Productive", "Work", "Dev", "Office"]: color = "#10B981" # Emerald
                
                productivity_breakdown.append({
                    "name": cat_name,
                    "value": count,
                    "color": color
                })
        except Exception as e:
            print(f"[Dashboard] Productivity Breakdown Error: {e}")

        # 9. Dynamic Metrics for Dashboard Cards
        if not kpis:
            try:
                q_high_cpu = select(func.count(func.distinct(AgentReportEntity.AgentId)))\
                    .where(AgentReportEntity.Timestamp >= start_dt)\
                    .where(AgentReportEntity.Timestamp <= end_dt)\
                    .where(AgentReportEntity.CpuUsage > 85)
                if tenantId:
                    q_high_cpu = q_high_cpu.where(AgentReportEntity.TenantId == tenantId)
                res_high_cpu = await db.execute(q_high_cpu)
                high_cpu_count = res_high_cpu.scalar() or 0
            except Exception as e:
                print(f"[Dashboard] High CPU Count Error: {e}")
    
            try:
                q_crit = select(func.count(EventLog.Id))\
                    .where(EventLog.Timestamp >= start_dt)\
                    .where(EventLog.Timestamp <= end_dt)\
                    .where((EventLog.Severity == 'Critical') | (EventLog.Severity == 'High'))
                if tenantId:
                    q_crit = q_crit.where(EventLog.AgentId.in_(tenant_agent_ids))
                res_crit = await db.execute(q_crit)
                critical_threats_count = res_crit.scalar() or 0
            except Exception:
                critical_threats_count = 0
                
            try:
                q_vio = select(func.count(EventLog.Id))\
                    .where(EventLog.Timestamp >= start_dt)\
                    .where(EventLog.Timestamp <= end_dt)\
                    .where((EventLog.Type.like('%Alert%')) | (EventLog.Type.like('%High%')))
                if tenantId:
                    q_vio = q_vio.where(EventLog.AgentId.in_(tenant_agent_ids))
                res_vio = await db.execute(q_vio)
                violations_count = res_vio.scalar() or 0
            except Exception as e:
                print(f"[Dashboard] Violations Count Error: {e}")
            
        low_battery_count = 0
        try:
            q_batt = select(Agent.PowerStatusJson).where(Agent.PowerStatusJson.isnot(None))
            if tenantId:
                q_batt = q_batt.where(Agent.TenantId == tenantId)
            res_batt = await db.execute(q_batt)
            for (pjson,) in res_batt.all():
                if pjson:
                    import json
                    try:
                        b = json.loads(pjson)
                        if b.get("BatteryStatus") == 1 and b.get("EstimatedChargeRemaining", 100) < 20:
                            low_battery_count += 1
                    except:
                        pass
        except Exception as e:
            print(f"[Dashboard] Low Battery Count Error: {e}")

        # 10. Real OS Distribution from Agent fleet
        win_count = 0
        lnx_count = 0
        mac_count = 0
        try:
            q_os = select(Agent.HardwareJson, Agent.Hostname)
            try: q_os = q_os.where(Agent.IsPendingUninstall == False)
            except Exception: pass
            if tenantId: q_os = q_os.where(Agent.TenantId == tenantId)
            res_os = await db.execute(q_os)
            for hw_json, hname in res_os.all():
                detected = None
                if hw_json:
                    try:
                        hw = json.loads(hw_json)
                        os_sys = str(hw.get("OsSystem", "")).lower()
                        if "win" in os_sys: detected = "Windows"
                        elif "linux" in os_sys: detected = "Linux"
                        elif "mac" in os_sys or "darwin" in os_sys: detected = "macOS"
                    except Exception:
                        pass
                if not detected and hname:
                    hn_lower = hname.lower()
                    if "mac" in hn_lower or "darwin" in hn_lower: detected = "macOS"
                    elif "win" in hn_lower or "desktop" in hn_lower or "raj" in hn_lower: detected = "Windows"
                    else: detected = "Linux"
                if detected == "Windows": win_count += 1
                elif detected == "macOS": mac_count += 1
                else: lnx_count += 1
        except Exception as e:
            print(f"[Dashboard] OS Dist Error: {e}")

        os_dist = [
            {"name": "Windows", "value": win_count},
            {"name": "Linux", "value": lnx_count},
            {"name": "macOS", "value": mac_count},
        ]

        # 11. Security Posture & Compliance Score (real fleet posture + open alerts)
        compliance_data = {"score": 100, "compliant": 0, "needsAttention": 0, "nonCompliant": 0}
        try:
            q_comp = select(Agent)
            try:
                q_comp = q_comp.where(Agent.IsPendingUninstall == False)
            except Exception:
                pass
            if tenantId:
                q_comp = q_comp.where(Agent.TenantId == tenantId)
            comp_agents = (await db.execute(q_comp)).scalars().all()

            open_alert_counts: dict[str, int] = {}
            high_alert_agents: set[str] = set()
            q_open_alerts = (
                select(DetectionAlert.AgentId, DetectionRule.Severity, func.count(DetectionAlert.Id))
                .outerjoin(DetectionRule, DetectionAlert.RuleId == DetectionRule.Id)
                .where(DetectionAlert.Status.in_(["New", "Investigating", "Confirmed"]))
                .group_by(DetectionAlert.AgentId, DetectionRule.Severity)
            )
            if tenantId:
                q_open_alerts = q_open_alerts.where(DetectionAlert.TenantId == tenantId)
            for a_id, sev, cnt in (await db.execute(q_open_alerts)).all():
                if not a_id:
                    continue
                open_alert_counts[a_id] = open_alert_counts.get(a_id, 0) + int(cnt or 0)
                if str(sev or "").lower() in ("critical", "high"):
                    high_alert_agents.add(a_id)

            if comp_agents:
                compliant_n = 0
                attention_n = 0
                non_compliant_n = 0
                score_sum = 0.0

                for ag in comp_agents:
                    risk_l = str(ag.RiskLevel or "").lower()
                    threat_sc = int(ag.ThreatScore or 0)
                    alerts_n = open_alert_counts.get(ag.AgentId, 0)
                    is_high_alert = ag.AgentId in high_alert_agents
                    outdated = bool(ag.Version and ag.Version != LATEST_AGENT_VERSION)

                    # Score starts at 100 per device and deducts objective control/risk penalties
                    ag_score = 100
                    if not ag.DiskEncrypted:
                        ag_score -= 15
                    if not ag.RequireMtls:
                        ag_score -= 10
                    if outdated:
                        ag_score -= 10
                    if not ag.AutoPatchEnabled:
                        ag_score -= 5
                    if ag.IsIsolated:
                        ag_score -= 30
                    if threat_sc > 0:
                        ag_score -= min(25, round(threat_sc * 0.5))
                    if alerts_n > 0:
                        ag_score -= min(20, alerts_n * 5)
                    score_sum += max(0, ag_score)

                    if ag.IsIsolated or risk_l in ("critical", "high") or threat_sc >= 60 or is_high_alert:
                        non_compliant_n += 1
                    elif (not ag.DiskEncrypted) or (not ag.RequireMtls) or outdated or threat_sc >= 25 or risk_l == "medium" or alerts_n > 0:
                        attention_n += 1
                    else:
                        compliant_n += 1

                total_n = len(comp_agents)
                raw_pcts = [
                    compliant_n * 100.0 / total_n,
                    attention_n * 100.0 / total_n,
                    non_compliant_n * 100.0 / total_n,
                ]
                floors = [int(p) for p in raw_pcts]
                remainder = 100 - sum(floors)
                for idx in sorted(range(3), key=lambda i: raw_pcts[i] - floors[i], reverse=True)[:remainder]:
                    floors[idx] += 1

                compliance_data = {
                    "score": round(score_sum / total_n),
                    "compliant": floors[0],
                    "needsAttention": floors[1],
                    "nonCompliant": floors[2],
                }
        except Exception as e:
            print(f"[Dashboard] Compliance Error: {e}")

        return {
            "agents": {"total": total_agents, "online": online_agents, "offline": offline_agents},
            "metrics": {
                "highResourceAgents": high_cpu_count,
                "lowBatteryAgents": low_battery_count,
                "recentViolations": violations_count,
                "criticalThreats": critical_threats_count
            },
            "resources": {
                "avgCpu": round(float(avg_cpu or 0), 1), 
                "avgMem": round(float(avg_mem or 0), 1), 
                "trend": trends 
            },
            "threats": threats,
            "recentLogs": recent_logs,
            "network": {
                "inboundMbps": inbound_mbps, 
                "outboundMbps": outbound_mbps, 
                "activeConnections": online_agents
            },
            "riskyAssets": risky_assets_data,
            "productivity": {
                "globalScore": int(fleet_score),
                "breakdown": productivity_breakdown
            },
            "osDistribution": os_dist,
            "compliance": compliance_data
        }
    except Exception as e:
        import traceback # type: ignore
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"detail": str(e), "trace": traceback.format_exc()})

@router.get("/dashboard/topology")
async def get_network_topology(
    tenantId: Optional[int] = None, 
    db: AsyncSession = Depends(get_db),
    current_user: "User" = Depends(get_current_user)
):
    if current_user.Role != "SuperAdmin":
        tenantId = current_user.TenantId
        
    # Fetch all agents to build a Star Topology (Central Server -> Agents)
    # This replaces the static hardcoded list
    q = select(Agent).where(Agent.IsPendingUninstall == False)
    if tenantId: q = q.where(Agent.TenantId == tenantId)
    res = await db.execute(q)
    agents = res.scalars().all()
    
    topology = []
    
    # Add a central node manually (The WatchSec Server)
    topology.append({
        "agentId": "Control-Server",
        "localIp": "192.168.1.5", # Or dynamic server IP
        "gateway": "192.168.1.1",
        "lastSeen": datetime.utcnow().isoformat(),
        "status": "Online",
        "type": "server"
    })
    
    for a in agents:
        status = "Offline"
        if a.LastSeen:
            if (datetime.utcnow() - a.LastSeen).total_seconds() < 300:
                status = "Online"
        
        topology.append({
            "agentId": a.Hostname or a.AgentId,
            "localIp": a.LocalIp or "Unknown",
            "gateway": "192.168.1.1", # Simplification: Assuming flat network for now
            "lastSeen": a.LastSeen.isoformat() if a.LastSeen else "",
            "status": status,
             "type": "agent"
        })
    
    # If empty, return at least empty list, handled by frontend
    return topology

