# Linux Log Analyzer (SRE Toolkit)

A production-ready Linux Log Analyzer built with Python 3.12, PostgreSQL, FastAPI, and Docker. It provides log ingestion offset-state tracking, automated security auditing, traffic load charting, multi-format report exports, and an interactive dashboard.

## Features

- **Robust Log Parsers**:
  - **Syslog**: BSD and ISO-8601 timestamps, extracting process, PID, and severity level diagnostics.
  - **Auth.log**: Identifies SSH successes, failures, invalid logins, and admin `sudo` execution details.
  - **Nginx Access**: Parses standard Combined Log Format, methods, status codes, paths, and user agents.
  - **Nginx Error**: Extracts connection IDs, PID, thread IDs, log levels, and error descriptions.
- **Rules & Analytics Engine**:
  - **SSH Brute Force**: Detects multiple failed SSH logins from single IP addresses within configurable windows.
  - **Web Attacks**: Detects common vulnerability scans, SQL injection, XSS, and Local File Inclusion (LFI) attempts.
  - **Traffic Anomaly**: Monitors request rates and alerts on single IP traffic spikes.
- **Reporting Forms**:
  - **Terminal Reports**: Rich, formatted tables inside the terminal console.
  - **JSON Reports**: Machine-readable JSON audits.
  - **HTML Reports**: Self-contained static HTML dashboards with modern dark-mode styles.
- **FastAPI Web Dashboard**:
  - Exposes interactive and responsive layouts under `/summary`, `/errors`, `/security`, and `/traffic`.
  - Serves JSON payloads automatically via content negotiation.

---

## Directory Structure

```text
linux_log_analyzer/
├── src/
│   ├── __init__.py
│   ├── config.py             # Settings using Pydantic Settings
│   ├── database.py           # Async SQLAlchemy Engine/Sessions
│   ├── models.py             # SQLAlchemy models/tables
│   ├── analyzer.py           # Core ingestion & analysis rules
│   ├── cli.py                # Command Line runner
│   └── web/
│       ├── __init__.py
│       ├── app.py            # FastAPI main app configuration
│       ├── router.py         # Route handlers & content negotiation
│       └── templates/
│           └── dashboard.html # Master dashboard template
├── tests/
│   ├── conftest.py          # Pytest SQLite fixtures
│   ├── test_parsers.py      # Parser unit tests
│   ├── test_analyzer.py     # Ingestion/Rules sweep tests
│   └── test_api.py          # FastAPI endpoint integration tests
├── .github/workflows/
│   └── ci.yml               # GitHub Actions pipeline
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Quick Start (Local Setup)

### 1. Initialize Virtual Environment
Ensure you have Python 3.12 installed.

```bash
# Create and activate virtual environment
python -m venv .venv
.venv\Scripts\activate      # Windows Powershell
# source .venv/bin/activate # Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

### 2. Ingest Logs via CLI
Run the command-line utility to parse logs. Since the system automatically creates the database schema on start, it will initialize the local database automatically.

To use a lightweight SQLite DB for local testing, modify the `DATABASE_URL` in `.env` to:
`DATABASE_URL=sqlite+aiosqlite:///./logs.db`

Now ingest logs:
```bash
# Ingest Syslog
python src/cli.py ingest -f path/to/syslog -t syslog

# Ingest Auth logs
python src/cli.py ingest -f path/to/auth.log -t auth

# Ingest Nginx Access logs
python src/cli.py ingest -f path/to/access.log -t nginx-access
```

### 3. Generate Reports via CLI
```bash
# Display rich report in terminal
python src/cli.py report -f terminal

# Export static HTML report dashboard
python src/cli.py report -f html -o reports/audit.html

# Export JSON report
python src/cli.py report -f json -o reports/audit.json
```

### 4. Start the Web Dashboard
Start the development server using Uvicorn:

```bash
python -m uvicorn src.web.app:app --reload
```
Open [http://localhost:8000](http://localhost:8000) to view the interactive dashboard.

---

## Running Tests
Run tests locally with `pytest`:

```bash
python -m pytest -v
```
Tests use a fast in-memory SQLite database automatically.
