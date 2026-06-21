import re
import logging
from datetime import datetime
from typing import Dict, Any, Optional
from src.parsers.base import BaseParser

logger = logging.getLogger("analyzer.syslog_parser")

class SyslogParser(BaseParser):
    def __init__(self):
        # Combined regex supporting:
        # ISO: 2026-06-19T12:00:00.123+01:00 hostname process[123]: message
        # BSD: Jun 19 12:00:00 hostname process[123]: message
        self.primary_pattern = re.compile(
            r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})"
            r"\s+(?P<hostname>[^\s]+)"
            r"\s+(?P<process>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
        )
        
        # Fallback pattern for logs that don't follow process: message structure (e.g. raw kernel logs)
        self.fallback_pattern = re.compile(
            r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})"
            r"\s+(?P<hostname>[^\s]+)"
            r"\s+(?P<message>.*)$"
        )

    def parse_timestamp(self, ts_str: str) -> datetime:
        ts_str = " ".join(ts_str.split())
        # Try ISO 8601
        try:
            return datetime.fromisoformat(ts_str)
        except ValueError:
            pass
        
        # Try BSD Syslog format
        try:
            parsed_dt = datetime.strptime(ts_str, "%b %d %H:%M:%S")
            current_year = datetime.now().year
            parsed_dt = parsed_dt.replace(year=current_year)
            # Rollback year if the log seems to be in the future (handling year-end transition)
            if (parsed_dt - datetime.now()).days > 7:
                parsed_dt = parsed_dt.replace(year=current_year - 1)
            return parsed_dt
        except ValueError:
            pass
            
        return datetime.now()

    def determine_severity(self, message: str) -> str:
        msg_lower = message.lower()
        if any(term in msg_lower for term in ["panic", "emergency", "fatal", "crit"]):
            return "critical"
        if any(term in msg_lower for term in ["error", "fail", "err"]):
            return "error"
        if any(term in msg_lower for term in ["warn", "warning"]):
            return "warning"
        return "info"

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        match = self.primary_pattern.match(line)
        if match:
            gd = match.groupdict()
            return {
                "timestamp": self.parse_timestamp(gd["timestamp"]),
                "hostname": gd["hostname"],
                "process": gd["process"].strip(),
                "pid": int(gd["pid"]) if gd["pid"] else None,
                "message": gd["message"].strip(),
                "severity": self.determine_severity(gd["message"])
            }
        
        # Try fallback
        match_fallback = self.fallback_pattern.match(line)
        if match_fallback:
            gd = match_fallback.groupdict()
            return {
                "timestamp": self.parse_timestamp(gd["timestamp"]),
                "hostname": gd["hostname"],
                "process": "system",
                "pid": None,
                "message": gd["message"].strip(),
                "severity": self.determine_severity(gd["message"])
            }
            
        logger.debug(f"Skipping unparseable syslog line: {line}")
        return None
