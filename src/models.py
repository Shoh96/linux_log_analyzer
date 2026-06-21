from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, BigInteger, Text, DateTime, func
from sqlalchemy.orm import Mapped, mapped_column
from src.database import Base

class ParsingCursor(Base):
    __tablename__ = "parsing_cursors"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    file_path: Mapped[str] = mapped_column(String(512), unique=True, nullable=False)
    last_position: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_parsed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), onupdate=func.now())

class SyslogEntry(Base):
    __tablename__ = "syslog_entries"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    process: Mapped[str] = mapped_column(String(255), index=True)
    pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(50), default="info", index=True)

class AuthEvent(Base):
    __tablename__ = "auth_events"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    hostname: Mapped[str] = mapped_column(String(255))
    process: Mapped[str] = mapped_column(String(255))
    pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    event_type: Mapped[str] = mapped_column(String(50), index=True)  # ssh_login_success, ssh_login_failure, sudo_execution, etc.
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    raw_message: Mapped[str] = mapped_column(Text)

class NginxAccessEvent(Base):
    __tablename__ = "nginx_access_events"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    remote_ip: Mapped[str] = mapped_column(String(100), index=True)
    remote_user: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    request_method: Mapped[str] = mapped_column(String(20))
    request_path: Mapped[str] = mapped_column(Text)
    http_version: Mapped[str] = mapped_column(String(20))
    status_code: Mapped[int] = mapped_column(Integer, index=True)
    bytes_sent: Mapped[int] = mapped_column(Integer)
    referer: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

class NginxErrorEvent(Base):
    __tablename__ = "nginx_error_events"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    log_level: Mapped[str] = mapped_column(String(50), index=True)
    process_id: Mapped[int] = mapped_column(Integer)
    thread_id: Mapped[int] = mapped_column(Integer)
    connection_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text)

class SuspiciousActivity(Base):
    __tablename__ = "suspicious_activities"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    category: Mapped[str] = mapped_column(String(50), index=True)  # brute_force, web_attack, ssh_brute_force, etc.
    severity: Mapped[str] = mapped_column(String(20))  # low, medium, high, critical
    source_ip: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    details: Mapped[str] = mapped_column(Text)
