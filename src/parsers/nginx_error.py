import re
import logging
from datetime import datetime
from typing import Dict, Any, Optional
from src.parsers.base import BaseParser

logger = logging.getLogger("analyzer.nginx_error_parser")

class NginxErrorParser(BaseParser):
    def __init__(self):
        # Nginx Error Log Regex
        self.pattern = re.compile(
            r"^(?P<timestamp>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+"
            r"\[(?P<level>[^\]]+)\]\s+"
            r"(?P<pid>\d+)#(?P<tid>\d+):\s+"
            r"(?:\*(?P<cid>\d+)\s+)?(?P<message>.*)$"
        )

    def parse_timestamp(self, ts_str: str) -> datetime:
        try:
            return datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S")
        except ValueError:
            pass
        return datetime.now()

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        match = self.pattern.match(line)
        if not match:
            logger.debug(f"Skipping unparseable nginx error line: {line}")
            return None
            
        gd = match.groupdict()
        return {
            "timestamp": self.parse_timestamp(gd["timestamp"]),
            "log_level": gd["level"],
            "process_id": int(gd["pid"]),
            "thread_id": int(gd["tid"]),
            "connection_id": int(gd["cid"]) if gd["cid"] else None,
            "message": gd["message"].strip()
        }
