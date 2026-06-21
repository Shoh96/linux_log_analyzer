import re
import logging
from typing import Dict, Any, Optional
from src.parsers.syslog import SyslogParser

logger = logging.getLogger("analyzer.auth_parser")

class AuthParser(SyslogParser):
    def __init__(self):
        super().__init__()
        # Regex to detect SSH success
        self.ssh_success_pattern = re.compile(
            r"Accepted\s+(?:publickey|password|keyboard-interactive|gssapi-with-mic)\s+for\s+(?P<username>[^\s]+)\s+from\s+(?P<ip>[^\s]+)"
        )
        # Regex to detect SSH failure
        self.ssh_fail_pattern = re.compile(
            r"Failed\s+(?:password|publickey|keyboard-interactive|gssapi-with-mic)\s+for\s+(?:invalid\s+user\s+)?(?P<username>[^\s]+)\s+from\s+(?P<ip>[^\s]+)"
        )
        # Regex to detect SSH invalid user attempts
        self.ssh_invalid_pattern = re.compile(
            r"Invalid\s+user\s+(?P<username>[^\s]+)\s+from\s+(?P<ip>[^\s]+)"
        )
        # Regex to detect sudo command executions
        self.sudo_pattern = re.compile(
            r"(?P<username>[^\s]+)\s*:\s*TTY=[^;]+;\s*PWD=[^;]+;\s*USER=(?P<target_user>[^\s]+)\s*;\s*COMMAND=(?P<command>.*)"
        )
        # Generic IP address regex for fallback extraction
        self.ip_regex = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        # Auth log is formatted exactly like syslog, so parse it with syslog regex first
        base_parsed = super().parse_line(line)
        if not base_parsed:
            return None

        message = base_parsed["message"]
        process = base_parsed["process"]
        
        event_type = "other"
        username = None
        ip_address = None

        # Analyze sshd events
        if "sshd" in process.lower():
            # Check success
            m_success = self.ssh_success_pattern.search(message)
            if m_success:
                event_type = "ssh_login_success"
                username = m_success.group("username")
                ip_address = m_success.group("ip")
            else:
                # Check failure
                m_fail = self.ssh_fail_pattern.search(message)
                if m_fail:
                    event_type = "ssh_login_failure"
                    username = m_fail.group("username")
                    ip_address = m_fail.group("ip")
                else:
                    # Check invalid user
                    m_invalid = self.ssh_invalid_pattern.search(message)
                    if m_invalid:
                        event_type = "ssh_login_failure"
                        username = m_invalid.group("username")
                        ip_address = m_invalid.group("ip")
                    elif "failed" in message.lower() or "failure" in message.lower():
                        event_type = "ssh_login_failure"

        # Analyze sudo events
        elif "sudo" in process.lower():
            m_sudo = self.sudo_pattern.search(message)
            if m_sudo:
                event_type = "sudo_execution"
                username = m_sudo.group("username")
                # Modify message slightly for rich details or keep original
            elif "session opened" in message:
                event_type = "sudo_session_open"
            elif "session closed" in message:
                event_type = "sudo_session_close"
                
        # Analyze password changes
        elif "passwd" in process.lower() or "password changed" in message.lower():
            event_type = "password_change"

        # Extract generic IP if found but not matched by specific regexes
        if not ip_address:
            ip_match = self.ip_regex.search(message)
            if ip_match:
                ip_address = ip_match.group(0)

        return {
            "timestamp": base_parsed["timestamp"],
            "hostname": base_parsed["hostname"],
            "process": process,
            "pid": base_parsed["pid"],
            "event_type": event_type,
            "username": username,
            "ip_address": ip_address,
            "raw_message": message
        }
