import os
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy import select, func, and_, or_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import (
    ParsingCursor, SyslogEntry, AuthEvent, NginxAccessEvent, NginxErrorEvent, SuspiciousActivity
)
from src.parsers.syslog import SyslogParser
from src.parsers.auth import AuthParser
from src.parsers.nginx_access import NginxAccessParser
from src.parsers.nginx_error import NginxErrorParser

logger = logging.getLogger("analyzer.engine")

class LogIngester:
    def __init__(self):
        self.parsers = {
            "syslog": SyslogParser(),
            "auth": AuthParser(),
            "nginx-access": NginxAccessParser(),
            "nginx-error": NginxErrorParser()
        }

    async def ingest_file(self, db: AsyncSession, file_path: str, log_type: str) -> int:
        if log_type not in self.parsers:
            raise ValueError(f"Unknown log type: {log_type}")
        
        if not os.path.exists(file_path):
            logger.error(f"Log file not found: {file_path}")
            return 0

        parser = self.parsers[log_type]
        
        # Get or create cursor for file offset tracking
        result = await db.execute(select(ParsingCursor).filter_by(file_path=file_path))
        cursor = result.scalars().first()
        if not cursor:
            cursor = ParsingCursor(file_path=file_path, last_position=0)
            db.add(cursor)
            await db.flush()

        last_pos = cursor.last_position
        file_size = os.path.getsize(file_path)

        # Handle log rotations: if file is smaller than last parsed position, assume rotation and reset
        if file_size < last_pos:
            logger.info(f"Log rotation detected for {file_path}. Resetting cursor position to 0.")
            last_pos = 0

        records_inserted = 0
        batch = []
        batch_size = 1000

        logger.info(f"Ingesting {log_type} from {file_path} (offset: {last_pos} bytes)")

        # Read line by line from last position using binary mode to safely track file offsets
        with open(file_path, "rb") as f:
            f.seek(last_pos)
            while True:
                line_bytes = f.readline()
                if not line_bytes:
                    break
                
                line = line_bytes.decode("utf-8", errors="ignore").strip()
                if not line:
                    continue

                parsed = parser.parse_line(line)
                if parsed:
                    # Construct appropriate model object
                    if log_type == "syslog":
                        obj = SyslogEntry(**parsed)
                    elif log_type == "auth":
                        obj = AuthEvent(**parsed)
                    elif log_type == "nginx-access":
                        obj = NginxAccessEvent(**parsed)
                    elif log_type == "nginx-error":
                        obj = NginxErrorEvent(**parsed)
                    
                    batch.append(obj)
                    
                    if len(batch) >= batch_size:
                        db.add_all(batch)
                        await db.flush()
                        records_inserted += len(batch)
                        batch = []
                
                last_pos = f.tell()

        if batch:
            db.add_all(batch)
            await db.flush()
            records_inserted += len(batch)

        cursor.last_position = last_pos
        cursor.last_parsed_at = datetime.now(timezone.utc)
        await db.commit()

        logger.info(f"Successfully ingested {records_inserted} records from {file_path}")
        return records_inserted


class LogAnalyzer:
    @staticmethod
    async def run_analysis_sweep(db: AsyncSession) -> List[SuspiciousActivity]:
        """
        Scans recently ingested events and inserts detected anomalies into the SuspiciousActivity table.
        """
        logger.info("Starting suspicious activity scanning sweep...")
        detected_activities = []

        # Time range: scan last 24 hours of logs
        now = datetime.now(timezone.utc)
        time_limit = now - timedelta(hours=24)

        # 1. SSH Brute Force Detection
        # Count failures by IP in the auth log
        ssh_failures = await db.execute(
            select(
                AuthEvent.ip_address,
                AuthEvent.username,
                func.count(AuthEvent.id).label("fail_count"),
                func.min(AuthEvent.timestamp).label("first_seen"),
                func.max(AuthEvent.timestamp).label("last_seen")
            )
            .filter(
                and_(
                    AuthEvent.event_type == "ssh_login_failure",
                    AuthEvent.timestamp >= time_limit,
                    AuthEvent.ip_address.isnot(None)
                )
            )
            .group_by(AuthEvent.ip_address, AuthEvent.username)
            .having(func.count(AuthEvent.id) >= settings.SUSPICIOUS_AUTH_FAIL_LIMIT)
        )
        
        for row in ssh_failures.all():
            ip, user, count, first, last = row
            # Check if this alert has already been logged to avoid duplication
            existing = await db.execute(
                select(SuspiciousActivity).filter_by(
                    category="ssh_brute_force",
                    source_ip=ip,
                    username=user
                )
            )
            if not existing.scalars().first():
                alert = SuspiciousActivity(
                    timestamp=last,
                    category="ssh_brute_force",
                    severity="high" if count > 15 else "medium",
                    source_ip=ip,
                    username=user,
                    details=f"SSH Brute Force: {count} failed login attempts from IP {ip} for user '{user}' between {first} and {last}."
                )
                db.add(alert)
                detected_activities.append(alert)

        # 2. Web Attack Signatures in Nginx Access Log
        # Common SQLi, XSS, and directory traversal signatures
        malicious_patterns = [
            r"\.\./\.\./",          # Directory Traversal
            r"etc/passwd",          # Local File Inclusion
            r"union\s+select",       # SQL Injection
            r"select\s+.*\s+from",   # SQL Injection
            r"<script>",            # Cross Site Scripting
            r"javascript:",         # Cross Site Scripting
            r"w00tw00t",            # Known vulnerability scanner pattern
            r"\.php",               # Scraping for php endpoints on likely non-php apps
        ]
        
        # Build conditions
        conditions = [NginxAccessEvent.request_path.op("~*")(pat) for pat in malicious_patterns] if db.bind.dialect.name == "postgresql" else [NginxAccessEvent.request_path.like(f"%{pat.replace(r'\\', '')}%") for pat in malicious_patterns]
        # SQLite uses LIKE since regex operators are not standard
        
        web_attacks = await db.execute(
            select(NginxAccessEvent)
            .filter(
                and_(
                    NginxAccessEvent.timestamp >= time_limit,
                    or_(*conditions) if db.bind.dialect.name == "postgresql" else or_(*(NginxAccessEvent.request_path.like(f"%{pat}%") for pat in ["../", "etc/passwd", "union", "select", "script", "w00t", ".php"]))
                )
            )
            .order_by(NginxAccessEvent.timestamp.desc())
        )

        for attack in web_attacks.scalars().all():
            existing = await db.execute(
                select(SuspiciousActivity).filter_by(
                    category="web_attack",
                    source_ip=attack.remote_ip,
                    details=f"Web attack payload detected in path: {attack.request_path}"
                )
            )
            if not existing.scalars().first():
                alert = SuspiciousActivity(
                    timestamp=attack.timestamp,
                    category="web_attack",
                    severity="high" if any(p in attack.request_path.lower() for p in ["etc/passwd", "union", "select"]) else "medium",
                    source_ip=attack.remote_ip,
                    details=f"Malicious payload/scanner detected: IP {attack.remote_ip} requested path '{attack.request_path}'"
                )
                db.add(alert)
                detected_activities.append(alert)

        # 3. Nginx High Traffic Anomaly
        traffic_limit = settings.SUSPICIOUS_TRAFFIC_LIMIT
        traffic_anomalies = await db.execute(
            select(
                NginxAccessEvent.remote_ip,
                func.count(NginxAccessEvent.id).label("req_count"),
                func.min(NginxAccessEvent.timestamp).label("start_time"),
                func.max(NginxAccessEvent.timestamp).label("end_time")
            )
            .filter(NginxAccessEvent.timestamp >= time_limit)
            .group_by(NginxAccessEvent.remote_ip)
            .having(func.count(NginxAccessEvent.id) >= traffic_limit)
        )

        for row in traffic_anomalies.all():
            ip, count, start, end = row
            duration = (end - start).total_seconds()
            if duration <= 0:
                duration = 1
            rate = count / duration
            
            # If the request rate is abnormally high
            if count >= settings.SUSPICIOUS_TRAFFIC_LIMIT:
                existing = await db.execute(
                    select(SuspiciousActivity).filter_by(
                        category="abnormal_traffic",
                        source_ip=ip
                    )
                )
                if not existing.scalars().first():
                    alert = SuspiciousActivity(
                        timestamp=end,
                        category="abnormal_traffic",
                        severity="high" if count > (traffic_limit * 3) else "medium",
                        source_ip=ip,
                        details=f"Rate Limit Spike: IP {ip} sent {count} requests within a short timeframe ({duration:.1f}s), average {rate:.2f} req/sec."
                    )
                    db.add(alert)
                    detected_activities.append(alert)

        await db.commit()
        logger.info(f"Sweep finished. Detected {len(detected_activities)} suspicious activities.")
        return detected_activities

    @staticmethod
    async def get_summary(db: AsyncSession) -> Dict[str, Any]:
        """
        Returns general metrics, DB counts, parsing status.
        """
        syslog_cnt = (await db.execute(select(func.count(SyslogEntry.id)))).scalar() or 0
        auth_cnt = (await db.execute(select(func.count(AuthEvent.id)))).scalar() or 0
        access_cnt = (await db.execute(select(func.count(NginxAccessEvent.id)))).scalar() or 0
        error_cnt = (await db.execute(select(func.count(NginxErrorEvent.id)))).scalar() or 0
        suspicious_cnt = (await db.execute(select(func.count(SuspiciousActivity.id)))).scalar() or 0

        # Parser states
        cursors = (await db.execute(select(ParsingCursor))).scalars().all()
        cursor_data = [
            {
                "file_path": c.file_path,
                "last_position": c.last_position,
                "last_parsed_at": c.last_parsed_at.isoformat() if c.last_parsed_at else None
            } for c in cursors
        ]

        return {
            "total_logs": syslog_cnt + auth_cnt + access_cnt + error_cnt,
            "counts": {
                "syslog": syslog_cnt,
                "auth": auth_cnt,
                "nginx_access": access_cnt,
                "nginx_error": error_cnt,
                "suspicious_activities": suspicious_cnt
            },
            "system_health": "Degraded" if suspicious_cnt > 10 else "Good" if suspicious_cnt == 0 else "Warning",
            "parsers": cursor_data
        }

    @staticmethod
    async def get_errors(db: AsyncSession) -> Dict[str, Any]:
        """
        Detailed summary of errors: syslog error counts, nginx error rates.
        """
        # Syslog top errors grouped by process and message prefix
        syslog_errors = await db.execute(
            select(
                SyslogEntry.process,
                SyslogEntry.severity,
                func.count(SyslogEntry.id).label("count"),
                func.max(SyslogEntry.timestamp).label("last_seen")
            )
            .filter(SyslogEntry.severity.in_(["error", "critical"]))
            .group_by(SyslogEntry.process, SyslogEntry.severity)
            .order_by(desc("count"))
            .limit(10)
        )

        # Nginx errors grouped by log level
        nginx_levels = await db.execute(
            select(
                NginxErrorEvent.log_level,
                func.count(NginxErrorEvent.id).label("count")
            )
            .group_by(NginxErrorEvent.log_level)
            .order_by(desc("count"))
        )

        # Nginx top error messages
        nginx_errors = await db.execute(
            select(
                NginxErrorEvent.message,
                func.count(NginxErrorEvent.id).label("count"),
                func.max(NginxErrorEvent.timestamp).label("last_seen")
            )
            .group_by(NginxErrorEvent.message)
            .order_by(desc("count"))
            .limit(10)
        )

        return {
            "syslog_top_errors": [
                {"process": r[0], "severity": r[1], "count": r[2], "last_seen": r[3].isoformat() if r[3] else None}
                for r in syslog_errors.all()
            ],
            "nginx_error_by_level": [
                {"level": r[0], "count": r[1]} for r in nginx_levels.all()
            ],
            "nginx_top_errors": [
                {"message": r[0], "count": r[1], "last_seen": r[2].isoformat() if r[2] else None}
                for r in nginx_errors.all()
            ]
        }

    @staticmethod
    async def get_security_report(db: AsyncSession) -> Dict[str, Any]:
        """
        Failed login statistics, SSH brute force indicators, sudo action history.
        """
        # SSH success vs failures
        login_stats = await db.execute(
            select(
                AuthEvent.event_type,
                func.count(AuthEvent.id).label("count")
            )
            .filter(AuthEvent.event_type.in_(["ssh_login_success", "ssh_login_failure"]))
            .group_by(AuthEvent.event_type)
        )
        login_counts = {r[0]: r[1] for r in login_stats.all()}

        # Top failed IPs
        failed_ips = await db.execute(
            select(
                AuthEvent.ip_address,
                func.count(AuthEvent.id).label("count")
            )
            .filter(AuthEvent.event_type == "ssh_login_failure")
            .group_by(AuthEvent.ip_address)
            .order_by(desc("count"))
            .limit(10)
        )

        # Top failed users
        failed_users = await db.execute(
            select(
                AuthEvent.username,
                func.count(AuthEvent.id).label("count")
            )
            .filter(AuthEvent.event_type == "ssh_login_failure")
            .group_by(AuthEvent.username)
            .order_by(desc("count"))
            .limit(10)
        )

        # Recent sudo commands
        sudo_commands = await db.execute(
            select(AuthEvent)
            .filter(AuthEvent.event_type == "sudo_execution")
            .order_by(AuthEvent.timestamp.desc())
            .limit(15)
        )

        # Suspicious activities
        suspicious_list = await db.execute(
            select(SuspiciousActivity)
            .order_by(SuspiciousActivity.timestamp.desc())
            .limit(20)
        )

        return {
            "ssh_logins": {
                "success": login_counts.get("ssh_login_success", 0),
                "failure": login_counts.get("ssh_login_failure", 0)
            },
            "top_failed_ips": [{"ip": r[0], "count": r[1]} for r in failed_ips.all() if r[0]],
            "top_failed_users": [{"username": r[0], "count": r[1]} for r in failed_users.all() if r[0]],
            "recent_sudo_executions": [
                {
                    "timestamp": s.timestamp.isoformat(),
                    "username": s.username,
                    "command": s.raw_message
                } for s in sudo_commands.scalars().all()
            ],
            "suspicious_activities": [
                {
                    "timestamp": s.timestamp.isoformat(),
                    "category": s.category,
                    "severity": s.severity,
                    "source_ip": s.source_ip,
                    "username": s.username,
                    "details": s.details
                } for s in suspicious_list.scalars().all()
            ]
        }

    @staticmethod
    async def get_traffic_report(db: AsyncSession) -> Dict[str, Any]:
        """
        Nginx traffic analysis, bandwidth, error ratios.
        """
        # Status code breakdown
        status_codes = await db.execute(
            select(
                NginxAccessEvent.status_code,
                func.count(NginxAccessEvent.id).label("count")
            )
            .group_by(NginxAccessEvent.status_code)
            .order_by(desc("count"))
        )

        # Total bandwidth
        total_bandwidth = (await db.execute(select(func.sum(NginxAccessEvent.bytes_sent)))).scalar() or 0

        # Top paths
        top_paths = await db.execute(
            select(
                NginxAccessEvent.request_path,
                func.count(NginxAccessEvent.id).label("count")
            )
            .group_by(NginxAccessEvent.request_path)
            .order_by(desc("count"))
            .limit(10)
        )

        # Top clients
        top_clients = await db.execute(
            select(
                NginxAccessEvent.remote_ip,
                func.count(NginxAccessEvent.id).label("count")
            )
            .group_by(NginxAccessEvent.remote_ip)
            .order_by(desc("count"))
            .limit(10)
        )

        # Requests over time (grouped by hour)
        requests_over_time = await db.execute(
            select(
                func.date_trunc("hour", NginxAccessEvent.timestamp).label("hour") if db.bind.dialect.name == "postgresql" 
                else func.strftime("%Y-%m-%d %H:00:00", NginxAccessEvent.timestamp).label("hour"),
                func.count(NginxAccessEvent.id).label("count")
            )
            .group_by("hour")
            .order_by("hour")
            .limit(24)
        )

        return {
            "status_code_distribution": [{"status": r[0], "count": r[1]} for r in status_codes.all()],
            "bandwidth_bytes": total_bandwidth,
            "top_requested_paths": [{"path": r[0], "count": r[1]} for r in top_paths.all()],
            "top_traffic_ips": [{"ip": r[0], "count": r[1]} for r in top_clients.all()],
            "requests_by_hour": [
                {"hour": r[0].isoformat() if hasattr(r[0], "isoformat") else r[0], "count": r[1]}
                for r in requests_over_time.all()
            ]
        }

    @classmethod
    def generate_json_report(cls, data: Dict[str, Any], output_path: str):
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"JSON report written to {output_path}")

    @classmethod
    def generate_terminal_report(cls, data: Dict[str, Any]) -> str:
        """
        Generates a rich, highly visible CLI representation.
        """
        from rich.console import Console
        from rich.table import Table
        from rich.panel import Panel
        from io import StringIO

        output = StringIO()
        console = Console(file=output, force_terminal=True, width=100)

        # Title Panel
        console.print(Panel(
            "[bold cyan]LINUX LOG ANALYZER REPORT[/bold cyan]\n"
            f"Generated At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"System Health: [bold green]{data.get('summary', {}).get('system_health', 'N/A')}[/bold green]",
            title="SRE Engine", subtitle="v1.0.0"
        ))

        # Overall Stats
        summary = data.get("summary", {})
        counts = summary.get("counts", {})
        stats_table = Table(title="Log Counts & Database Stats", show_header=True, header_style="bold magenta")
        stats_table.add_column("Metric", style="dim")
        stats_table.add_column("Count", justify="right")
        stats_table.add_row("Total Logs Processed", str(summary.get("total_logs", 0)))
        stats_table.add_row("Syslog Logs", str(counts.get("syslog", 0)))
        stats_table.add_row("Auth Logs", str(counts.get("auth", 0)))
        stats_table.add_row("Nginx Access Logs", str(counts.get("nginx_access", 0)))
        stats_table.add_row("Nginx Error Logs", str(counts.get("nginx_error", 0)))
        stats_table.add_row("Detected Anomalies / Security Alerts", f"[bold red]{counts.get('suspicious_activities', 0)}[/bold red]")
        console.print(stats_table)
        console.print()

        # Errors Section
        errors = data.get("errors", {})
        syslog_top = errors.get("syslog_top_errors", [])
        if syslog_top:
            syslog_table = Table(title="Top Syslog Errors", show_header=True, header_style="bold yellow")
            syslog_table.add_column("Process")
            syslog_table.add_column("Severity")
            syslog_table.add_column("Count", justify="right")
            syslog_table.add_column("Last Seen")
            for r in syslog_top:
                syslog_table.add_row(r["process"], r["severity"], str(r["count"]), r["last_seen"][:19] if r["last_seen"] else "")
            console.print(syslog_table)
            console.print()

        # Security Section
        security = data.get("security", {})
        logins = security.get("ssh_logins", {})
        console.print(f"[bold red]SSH Authentication Profile:[/bold red] Successes: [bold green]{logins.get('success', 0)}[/bold green] | Failures: [bold red]{logins.get('failure', 0)}[/bold red]")
        console.print()

        suspicious = security.get("suspicious_activities", [])
        if suspicious:
            sec_table = Table(title="Recent Security Incidents / Anomalies", show_header=True, header_style="bold red")
            sec_table.add_column("Time", style="dim")
            sec_table.add_column("Category")
            sec_table.add_column("Severity", style="bold")
            sec_table.add_column("Source IP")
            sec_table.add_column("Details")
            for s in suspicious[:8]:
                sev_color = "red" if s["severity"] == "high" or s["severity"] == "critical" else "yellow"
                sec_table.add_row(
                    s["timestamp"][:19],
                    s["category"],
                    f"[{sev_color}]{s['severity'].upper()}[/{sev_color}]",
                    s["source_ip"] or "local",
                    s["details"][:60] + "..." if len(s["details"]) > 60 else s["details"]
                )
            console.print(sec_table)
            console.print()

        # Traffic Section
        traffic = data.get("traffic", {})
        paths = traffic.get("top_requested_paths", [])
        if paths:
            path_table = Table(title="Top Nginx Requested Paths", show_header=True, header_style="bold blue")
            path_table.add_column("Path")
            path_table.add_column("Requests", justify="right")
            for p in paths[:5]:
                path_table.add_row(p["path"], str(p["count"]))
            console.print(path_table)
            console.print()

        return output.getvalue()

    @classmethod
    def generate_html_report(cls, data: Dict[str, Any], output_path: str):
        """
        Generates a premium HTML report using standard inline CSS variables,
        dark-mode design, glassmorphism card layouts, tables, and responsive grids.
        """
        summary = data.get("summary", {})
        counts = summary.get("counts", {})
        errors = data.get("errors", {})
        security = data.get("security", {})
        traffic = data.get("traffic", {})

        # Compute variables for charts or summaries
        health_color = "#10b981" if summary.get("system_health") == "Good" else "#f59e0b" if summary.get("system_health") == "Warning" else "#ef4444"
        
        # Build options for Javascript charts
        labels_by_hour = [r["hour"][-8:-3] if "T" in r["hour"] else r["hour"] for r in traffic.get("requests_by_hour", [])]
        counts_by_hour = [r["count"] for r in traffic.get("requests_by_hour", [])]
        
        status_labels = [str(r["status"]) for r in traffic.get("status_code_distribution", [])]
        status_counts = [r["count"] for r in traffic.get("status_code_distribution", [])]

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux Log Analyzer - Diagnostic Report</title>
    <!-- Outfit Font -->
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap" rel="stylesheet">
    <!-- ChartJS for interactive graphs -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {{
            --bg-color: #0b0f19;
            --surface-color: rgba(17, 24, 39, 0.7);
            --border-color: rgba(255, 255, 255, 0.08);
            --text-color: #f3f4f6;
            --text-muted: #9ca3af;
            --primary: #3b82f6;
            --accent: #c084fc;
            --danger: #ef4444;
            --warning: #f59e0b;
            --success: #10b981;
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Outfit', sans-serif;
        }}

        body {{
            background: var(--bg-color);
            background-image: radial-gradient(circle at 10% 20%, rgba(120, 50, 255, 0.15) 0%, transparent 40%),
                              radial-gradient(circle at 90% 80%, rgba(59, 130, 246, 0.15) 0%, transparent 40%);
            background-attachment: fixed;
            color: var(--text-color);
            min-height: 100vh;
            padding: 2rem 1rem;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 2rem;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 2rem;
        }}

        .title-area h1 {{
            font-size: 2.2rem;
            font-weight: 700;
            letter-spacing: -0.5px;
            background: linear-gradient(135deg, #60a5fa, #c084fc);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}

        .title-area p {{
            color: var(--text-muted);
            margin-top: 0.25rem;
            font-size: 0.95rem;
        }}

        .health-badge {{
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border-color);
            padding: 0.6rem 1.2rem;
            border-radius: 12px;
            display: flex;
            align-items: center;
            gap: 0.6rem;
            font-weight: 600;
            font-size: 0.9rem;
        }}

        .health-dot {{
            width: 10px;
            height: 10px;
            border-radius: 50%;
            background: {health_color};
            box-shadow: 0 0 10px {health_color};
        }}

        /* Metrics Cards Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2.5rem;
        }}

        .card {{
            background: var(--surface-color);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            padding: 1.5rem;
            backdrop-filter: blur(16px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.3);
            transition: transform 0.2s ease, border-color 0.2s ease;
        }}

        .card:hover {{
            transform: translateY(-2px);
            border-color: rgba(255, 255, 255, 0.15);
        }}

        .stat-card .label {{
            color: var(--text-muted);
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 0.5rem;
        }}

        .stat-card .value {{
            font-size: 2rem;
            font-weight: 700;
        }}

        .stat-card.suspicious .value {{
            color: var(--danger);
        }}

        /* Main Content Grid */
        .content-grid {{
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 2rem;
            margin-bottom: 2rem;
        }}

        @media (max-width: 900px) {{
            .content-grid {{
                grid-template-columns: 1fr;
            }}
        }}

        h2 {{
            font-size: 1.3rem;
            font-weight: 600;
            margin-bottom: 1.2rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 0.9rem;
        }}

        th, td {{
            padding: 0.85rem;
            border-bottom: 1px solid var(--border-color);
        }}

        th {{
            color: var(--text-muted);
            font-weight: 600;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        tr:last-child td {{
            border-bottom: none;
        }}

        .badge {{
            padding: 0.2rem 0.5rem;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }}

        .badge-critical {{ background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.3); }}
        .badge-high {{ background: rgba(245, 158, 11, 0.15); color: var(--warning); border: 1px solid rgba(245, 158, 11, 0.3); }}
        .badge-medium {{ background: rgba(59, 130, 246, 0.15); color: var(--primary); border: 1px solid rgba(59, 130, 246, 0.3); }}
        .badge-low {{ background: rgba(16, 185, 129, 0.15); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.3); }}

        .badge-success {{ background: rgba(16, 185, 129, 0.15); color: var(--success); }}
        .badge-failure {{ background: rgba(239, 68, 68, 0.15); color: var(--danger); }}

        .chart-container {{
            position: relative;
            height: 250px;
            width: 100%;
            margin-top: 1rem;
        }}

        .list-item {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.75rem 0;
            border-bottom: 1px solid var(--border-color);
        }}

        .list-item:last-child {{
            border-bottom: none;
        }}

        .list-item .details {{
            display: flex;
            flex-direction: column;
            gap: 0.2rem;
        }}

        .list-item .title {{
            font-weight: 600;
        }}

        .list-item .subtitle {{
            font-size: 0.8rem;
            color: var(--text-muted);
        }}

        .list-item .value-col {{
            font-weight: 700;
            font-size: 1.1rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="title-area">
                <h1>Linux Log Analyzer</h1>
                <p>System Diagnostics and Security Verification Audit</p>
            </div>
            <div class="health-badge">
                <div class="health-dot"></div>
                System Health: {summary.get("system_health")}
            </div>
        </header>

        <!-- Stats Grid -->
        <section class="stats-grid">
            <div class="card stat-card">
                <p class="label">Total Logs</p>
                <p class="value">{summary.get("total_logs", 0):,}</p>
            </div>
            <div class="card stat-card">
                <p class="label">Syslog Entries</p>
                <p class="value">{counts.get("syslog", 0):,}</p>
            </div>
            <div class="card stat-card">
                <p class="label">Nginx Traffic</p>
                <p class="value">{counts.get("nginx_access", 0):,}</p>
            </div>
            <div class="card stat-card suspicious">
                <p class="label">Anomalies Detected</p>
                <p class="value">{counts.get("suspicious_activities", 0):,}</p>
            </div>
        </section>

        <!-- Main content grid -->
        <div class="content-grid">
            <!-- Left Side: Incidents and Errors -->
            <div style="display: flex; flex-direction: column; gap: 2rem;">
                <!-- Security Incidents -->
                <div class="card">
                    <h2>⚠️ Security Incidents & Anomalies (Recent)</h2>
                    {"<p style='color: var(--text-muted); padding: 1rem 0;'>No suspicious activities detected in the last 24 hours.</p>" if not security.get("suspicious_activities") else f"""
                    <table style="margin-top: 0.5rem;">
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Category</th>
                                <th>Severity</th>
                                <th>Source IP</th>
                                <th>Description</th>
                            </tr>
                        </thead>
                        <tbody>
                            {"".join(f'''
                            <tr>
                                <td style="color: var(--text-muted); font-size: 0.8rem; white-space: nowrap;">{s["timestamp"][:19].replace("T", " ")}</td>
                                <td>{s["category"]}</td>
                                <td><span class="badge badge-{s["severity"]}">{s["severity"]}</span></td>
                                <td style="font-family: monospace;">{s["source_ip"] or "local"}</td>
                                <td>{s["details"]}</td>
                            </tr>
                            ''' for s in security["suspicious_activities"][:10])}
                        </tbody>
                    </table>
                    """}
                </div>

                <!-- Nginx Errors -->
                <div class="card">
                    <h2>❌ Top Nginx Error Messages</h2>
                    {"<p style='color: var(--text-muted); padding: 1rem 0;'>No nginx error records found.</p>" if not errors.get("nginx_top_errors") else f"""
                    <table>
                        <thead>
                            <tr>
                                <th>Error Message</th>
                                <th style="text-align: right;">Count</th>
                                <th>Last Seen</th>
                            </tr>
                        </thead>
                        <tbody>
                            {"".join(f'''
                            <tr>
                                <td style="font-family: monospace; font-size: 0.8rem; max-width: 450px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">{e["message"]}</td>
                                <td style="text-align: right; font-weight: 700;">{e["count"]}</td>
                                <td style="color: var(--text-muted); font-size: 0.8rem;">{e["last_seen"][:19].replace("T", " ") if e["last_seen"] else "N/A"}</td>
                            </tr>
                            ''' for e in errors["nginx_top_errors"][:6])}
                        </tbody>
                    </table>
                    """}
                </div>
            </div>

            <!-- Right Side: Sidebar Analytics -->
            <div style="display: flex; flex-direction: column; gap: 2rem;">
                <!-- Auth Logins -->
                <div class="card">
                    <h2>🔑 SSH Auth Summary</h2>
                    <div style="display: flex; justify-content: space-around; margin: 1.5rem 0;">
                        <div style="text-align: center;">
                            <p style="font-size: 2.2rem; font-weight: 700; color: var(--success);">{security.get("ssh_logins", {}).get("success", 0)}</p>
                            <p style="color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase;">Successes</p>
                        </div>
                        <div style="text-align: center;">
                            <p style="font-size: 2.2rem; font-weight: 700; color: var(--danger);">{security.get("ssh_logins", {}).get("failure", 0)}</p>
                            <p style="color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase;">Failures</p>
                        </div>
                    </div>
                    
                    <h3 style="font-size: 0.9rem; font-weight: 600; border-top: 1px solid var(--border-color); padding-top: 1rem; margin-bottom: 0.5rem;">Top Attack source IPs</h3>
                    {"<p style='color: var(--text-muted); font-size: 0.8rem;'>No ssh login failures recorded.</p>" if not security.get("top_failed_ips") else "".join(f'''
                    <div class="list-item">
                        <span style="font-family: monospace;">{ip_item["ip"]}</span>
                        <span style="color: var(--danger); font-weight: 600;">{ip_item["count"]} fails</span>
                    </div>
                    ''' for ip_item in security["top_failed_ips"][:5])}
                </div>

                <!-- Web Traffic Graph -->
                <div class="card">
                    <h2>📊 Web Request Load (24h)</h2>
                    <div class="chart-container">
                        <canvas id="trafficChart"></canvas>
                    </div>
                </div>

                <!-- Web Status Code Pie -->
                <div class="card">
                    <h2>🎯 Response Codes</h2>
                    <div class="chart-container" style="height: 200px;">
                        <canvas id="statusChart"></canvas>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        // Traffic Chart (hourly line)
        const ctxTraffic = document.getElementById('trafficChart').getContext('2d');
        new Chart(ctxTraffic, {{
            type: 'line',
            data: {{
                labels: {json.dumps(labels_by_hour)},
                datasets: [{{
                    label: 'Requests',
                    data: {json.dumps(counts_by_hour)},
                    borderColor: '#3b82f6',
                    backgroundColor: 'rgba(59, 130, 246, 0.1)',
                    tension: 0.4,
                    fill: true,
                    borderWidth: 2
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ legend: {{ display: false }} }},
                scales: {{
                    x: {{ grid: {{ display: false }}, ticks: {{ color: '#9ca3af' }} }},
                    y: {{ grid: {{ color: 'rgba(255, 255, 255, 0.05)' }}, ticks: {{ color: '#9ca3af', precision: 0 }} }}
                }}
            }}
        }});

        // Status Chart (doughnut)
        const ctxStatus = document.getElementById('statusChart').getContext('2d');
        new Chart(ctxStatus, {{
            type: 'doughnut',
            data: {{
                labels: {json.dumps(status_labels)},
                datasets: [{{
                    data: {json.dumps(status_counts)},
                    backgroundColor: [
                        '#10b981', // 2xx
                        '#3b82f6', // 3xx
                        '#f59e0b', // 4xx
                        '#ef4444', // 5xx
                        '#8b5cf6'  // others
                    ],
                    borderWidth: 0
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'right',
                        labels: {{ color: '#f3f4f6', font: {{ family: 'Outfit' }} }}
                    }}
                }}
            }}
        }});
    </script>
</body>
</html>
"""
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        logger.info(f"HTML report written to {output_path}")
