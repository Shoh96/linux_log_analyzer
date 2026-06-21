import pytest
from httpx import AsyncClient, ASGITransport
from src.web.app import app

@pytest.mark.asyncio
async def test_api_endpoints_json(init_test_db):
    # Setup test HTTP client mounting FastAPI ASGI application
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Check /summary endpoint in JSON format
        res = await ac.get("/summary?format=json")
        assert res.status_code == 200
        data = res.json()
        assert "total_logs" in data
        assert "system_health" in data
        assert "counts" in data

        # Check /errors endpoint in JSON format
        res = await ac.get("/errors?format=json")
        assert res.status_code == 200
        data = res.json()
        assert "syslog_top_errors" in data
        assert "nginx_top_errors" in data

        # Check /security endpoint in JSON format
        res = await ac.get("/security?format=json")
        assert res.status_code == 200
        data = res.json()
        assert "ssh_logins" in data
        assert "recent_sudo_executions" in data
        assert "suspicious_activities" in data

        # Check /traffic endpoint in JSON format
        res = await ac.get("/traffic?format=json")
        assert res.status_code == 200
        data = res.json()
        assert "status_code_distribution" in data
        assert "top_requested_paths" in data
        assert "requests_by_hour" in data


@pytest.mark.asyncio
async def test_api_endpoints_html(init_test_db):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        html_headers = {"accept": "text/html"}

        # Validate summary page renders HTML
        res = await ac.get("/summary", headers=html_headers)
        assert res.status_code == 200
        assert "<html" in res.text.lower()
        assert "dashboard overview" in res.text.lower()

        # Validate errors page renders HTML
        res = await ac.get("/errors", headers=html_headers)
        assert res.status_code == 200
        assert "error diagnostics" in res.text.lower()

        # Validate security page renders HTML
        res = await ac.get("/security", headers=html_headers)
        assert res.status_code == 200
        assert "security analytics" in res.text.lower()

        # Validate traffic page renders HTML
        res = await ac.get("/traffic", headers=html_headers)
        assert res.status_code == 200
        assert "web traffic analysis" in res.text.lower()
