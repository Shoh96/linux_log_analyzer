import re
import logging
from datetime import datetime
from typing import Dict, Any, Optional
from src.parsers.base import BaseParser

logger = logging.getLogger("analyzer.nginx_access_parser")

class NginxAccessParser(BaseParser):
    def __init__(self):
        # Combined Log Format Regex
        self.pattern = re.compile(
            r'^(?P<ip>[^\s]+)\s+(?P<ident>[^\s]+)\s+(?P<user>[^\s]+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
        )
        # Request components regex
        self.request_pattern = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>[^\s]+)\s+HTTP/(?P<version>[\d\.]+)$")

    def parse_timestamp(self, ts_str: str) -> datetime:
        try:
            return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            pass
            
        # Try parsing without timezone offset just in case
        try:
            # Strip timezone offset if present and parse
            parts = ts_str.split()
            dt = datetime.strptime(parts[0], "%d/%b/%Y:%H:%M:%S")
            return dt
        except ValueError:
            pass
            
        return datetime.now()

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        match = self.pattern.match(line)
        if not match:
            logger.debug(f"Skipping unparseable nginx access line: {line}")
            return None
            
        gd = match.groupdict()
        
        # Parse the HTTP request line
        request = gd["request"]
        req_match = self.request_pattern.match(request)
        if req_match:
            req_gd = req_match.groupdict()
            method = req_gd["method"]
            path = req_gd["path"]
            version = req_gd["version"] or "1.1"
        else:
            # Fallback for malformed/suspicious requests
            method = "INVALID"
            path = request
            version = "1.0"

        bytes_sent = gd["bytes"]
        bytes_sent_val = int(bytes_sent) if bytes_sent.isdigit() else 0

        return {
            "timestamp": self.parse_timestamp(gd["timestamp"]),
            "remote_ip": gd["ip"],
            "remote_user": gd["user"] if gd["user"] != "-" else None,
            "request_method": method,
            "request_path": path,
            "http_version": version,
            "status_code": int(gd["status"]),
            "bytes_sent": bytes_sent_val,
            "referer": gd["referer"] if gd["referer"] != "-" else None,
            "user_agent": gd["user_agent"] if gd["user_agent"] != "-" else None
        }
