import pytest
from datetime import datetime
from src.parsers.syslog import SyslogParser
from src.parsers.auth import AuthParser
from src.parsers.nginx_access import NginxAccessParser
from src.parsers.nginx_error import NginxErrorParser

def test_syslog_parser_bsd():
    parser = SyslogParser()
    line = "Jun 19 12:30:45 ubuntu-server systemd[123]: Started PostgreSQL Database Service."
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["hostname"] == "ubuntu-server"
    assert parsed["process"] == "systemd"
    assert parsed["pid"] == 123
    assert "PostgreSQL" in parsed["message"]
    assert parsed["severity"] == "info"
    assert isinstance(parsed["timestamp"], datetime)

def test_syslog_parser_iso():
    parser = SyslogParser()
    line = "2026-06-19T12:30:45.678+01:00 my-host systemd: Starting Service..."
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["hostname"] == "my-host"
    assert parsed["process"] == "systemd"
    assert parsed["pid"] is None
    assert parsed["message"] == "Starting Service..."
    assert parsed["severity"] == "info"

def test_syslog_parser_fallback():
    parser = SyslogParser()
    line = "Jun 19 12:30:45 my-host Kernel message without process colon format."
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["hostname"] == "my-host"
    assert parsed["process"] == "system"
    assert parsed["pid"] is None
    assert "Kernel message" in parsed["message"]

def test_auth_parser_ssh_success():
    parser = AuthParser()
    line = "Jun 19 12:30:45 myhost sshd[1234]: Accepted publickey for root from 192.168.1.100 port 54321 ssh2: RSA SHA256:xyz"
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["event_type"] == "ssh_login_success"
    assert parsed["username"] == "root"
    assert parsed["ip_address"] == "192.168.1.100"

def test_auth_parser_ssh_failure():
    parser = AuthParser()
    line = "Jun 19 12:30:45 myhost sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 54322 ssh2"
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["event_type"] == "ssh_login_failure"
    assert parsed["username"] == "admin"
    assert parsed["ip_address"] == "192.168.1.105"

def test_auth_parser_sudo():
    parser = AuthParser()
    line = "Jun 19 12:30:45 myhost sudo[999]: chama : TTY=pts/0 ; PWD=/home/chama ; USER=root ; COMMAND=/bin/systemctl restart nginx"
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["event_type"] == "sudo_execution"
    assert parsed["username"] == "chama"
    assert "restart nginx" in parsed["raw_message"]

def test_nginx_access_parser():
    parser = NginxAccessParser()
    line = '192.168.1.50 - - [19/Jun/2026:12:30:45 +0100] "GET /api/v1/users HTTP/1.1" 200 456 "http://referer.com" "Mozilla/5.0"'
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["remote_ip"] == "192.168.1.50"
    assert parsed["remote_user"] is None
    assert parsed["request_method"] == "GET"
    assert parsed["request_path"] == "/api/v1/users"
    assert parsed["status_code"] == 200
    assert parsed["bytes_sent"] == 456
    assert parsed["referer"] == "http://referer.com"
    assert "Mozilla" in parsed["user_agent"]

def test_nginx_access_parser_malformed():
    parser = NginxAccessParser()
    line = '192.168.1.50 - - [19/Jun/2026:12:30:45 +0100] "GET /some/malformed/url" 400 0 "-" "-"'
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["request_method"] == "INVALID"
    assert parsed["request_path"] == "GET /some/malformed/url"
    assert parsed["status_code"] == 400

def test_nginx_error_parser():
    parser = NginxErrorParser()
    line = "2026/06/19 12:30:45 [error] 1234#1234: *5678 client intended to send too large body: 1249912 bytes, client: 192.168.1.50"
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["log_level"] == "error"
    assert parsed["process_id"] == 1234
    assert parsed["thread_id"] == 1234
    assert parsed["connection_id"] == 5678
    assert "too large body" in parsed["message"]

def test_nginx_error_parser_no_connection():
    parser = NginxErrorParser()
    line = "2026/06/19 12:30:45 [alert] 1234#1234: message without connection context"
    parsed = parser.parse_line(line)
    
    assert parsed is not None
    assert parsed["log_level"] == "alert"
    assert parsed["connection_id"] is None
    assert parsed["message"] == "message without connection context"
