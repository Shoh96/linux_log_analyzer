import os
import tempfile
import pytest
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import (
    ParsingCursor, SyslogEntry, AuthEvent, NginxAccessEvent, NginxErrorEvent, SuspiciousActivity
)
from src.analyzer import LogIngester, LogAnalyzer
from src.config import settings

@pytest.mark.asyncio
async def test_log_ingester_with_offsets(db_session: AsyncSession):
    # Prepare dummy log lines
    lines = [
        "Jun 19 12:00:00 server-1 systemd[1]: Message 1\n",
        "Jun 19 12:01:00 server-1 systemd[1]: Message 2\n",
        "Jun 19 12:02:00 server-1 systemd[1]: Message 3\n"
    ]
    
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".log") as tmp:
        tmp.writelines(lines)
        tmp_path = tmp.name

    try:
        ingester = LogIngester()
        
        # First Ingest: Ingest all 3 lines
        inserted = await ingester.ingest_file(db_session, tmp_path, "syslog")
        assert inserted == 3
        
        # Verify database has 3 entries
        res = await db_session.execute(select(SyslogEntry))
        entries = res.scalars().all()
        assert len(entries) == 3
        
        # Verify Cursor is updated
        cursor_res = await db_session.execute(select(ParsingCursor).filter_by(file_path=tmp_path))
        cursor = cursor_res.scalars().first()
        assert cursor is not None
        assert cursor.last_position > 0
        original_pos = cursor.last_position

        # Append more logs
        new_lines = [
            "Jun 19 12:03:00 server-1 systemd[1]: Message 4\n",
            "Jun 19 12:04:00 server-1 systemd[1]: Message 5\n"
        ]
        with open(tmp_path, "a") as f:
            f.writelines(new_lines)
            
        # Second Ingest: Should only ingest the 2 new lines
        inserted_2 = await ingester.ingest_file(db_session, tmp_path, "syslog")
        assert inserted_2 == 2
        
        # Verify total database has 5 entries now
        res_2 = await db_session.execute(select(SyslogEntry))
        assert len(res_2.scalars().all()) == 5
        
        # Cursor should have moved forward
        await db_session.refresh(cursor)
        assert cursor.last_position > original_pos

    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@pytest.mark.asyncio
async def test_brute_force_detection(db_session: AsyncSession):
    # Set limit to 3 for testing
    settings.SUSPICIOUS_AUTH_FAIL_LIMIT = 3
    now = datetime.now(timezone.utc)
    
    # Insert 3 failed logins for same IP & user
    for i in range(3):
        event = AuthEvent(
            timestamp=now - timedelta(minutes=i),
            hostname="test-host",
            process="sshd",
            pid=123,
            event_type="ssh_login_failure",
            username="malicious_user",
            ip_address="192.168.10.10",
            raw_message="Failed password for malicious_user"
        )
        db_session.add(event)
    await db_session.commit()
    
    # Run analysis
    alerts = await LogAnalyzer.run_analysis_sweep(db_session)
    assert len(alerts) == 1
    assert alerts[0].category == "ssh_brute_force"
    assert alerts[0].source_ip == "192.168.10.10"
    assert alerts[0].username == "malicious_user"
    assert "3 failed login attempts" in alerts[0].details


@pytest.mark.asyncio
async def test_web_attack_detection(db_session: AsyncSession):
    now = datetime.now(timezone.utc)
    
    # Malicious request
    attack_event = NginxAccessEvent(
        timestamp=now,
        remote_ip="10.0.0.99",
        remote_user=None,
        request_method="GET",
        request_path="/index.php?id=1%20UNION%20SELECT%20username,password%20from%20users",
        http_version="1.1",
        status_code=200,
        bytes_sent=1234,
        referer=None,
        user_agent="SQLi Scanner v1"
    )
    db_session.add(attack_event)
    await db_session.commit()
    
    alerts = await LogAnalyzer.run_analysis_sweep(db_session)
    assert len(alerts) >= 1
    assert any(a.category == "web_attack" and a.source_ip == "10.0.0.99" for a in alerts)


@pytest.mark.asyncio
async def test_traffic_anomaly_detection(db_session: AsyncSession):
    settings.SUSPICIOUS_TRAFFIC_LIMIT = 5
    now = datetime.now(timezone.utc)
    
    # Insert 6 requests within 10 seconds for the same IP
    for i in range(6):
        event = NginxAccessEvent(
            timestamp=now - timedelta(seconds=i),
            remote_ip="192.168.200.5",
            remote_user=None,
            request_method="GET",
            request_path="/api/resource",
            http_version="1.1",
            status_code=200,
            bytes_sent=100
        )
        db_session.add(event)
    await db_session.commit()
    
    alerts = await LogAnalyzer.run_analysis_sweep(db_session)
    assert any(a.category == "abnormal_traffic" and a.source_ip == "192.168.200.5" for a in alerts)
