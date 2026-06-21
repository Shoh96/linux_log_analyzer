# Production Deployment Guide - Linux Log Analyzer

This guide details steps for deploying the Linux Log Analyzer in production environments, covering container setup, host log mounts, cron automation, security controls, and logrotate integrations.

---

## 1. Containerized Ingestion & Web App (Docker Compose)

The analyzer includes a `docker-compose.yml` file configuring a PostgreSQL database alongside the FastAPI dashboard app.

### Configuration Variables (.env)
Before launching, copy `.env.example` to `.env` and adjust the variables:
```env
APP_ENV=production
LOG_LEVEL=INFO
DATABASE_URL=postgresql+asyncpg://postgres:securepassword@db:5432/log_analyzer
SUSPICIOUS_AUTH_FAIL_LIMIT=5
SUSPICIOUS_TRAFFIC_LIMIT=100
SUSPICIOUS_WINDOW_SECONDS=60
```

### Launch Containers
Run the following command to build and launch the application services in detached daemon mode:
```bash
docker compose up --build -d
```

Verify service status:
```bash
docker compose ps
docker compose logs -f web
```

---

## 2. Ingesting Host Logs Inside the Container

To parse the host's actual system logs (e.g. `/var/log/syslog`, `/var/log/nginx/access.log`), we mount the host's log directory as a read-only volume.

### Mounting Host Volumes
In your `docker-compose.yml`, mount the target directories to the `web` container under `/var/log/host_logs`:
```yaml
services:
  web:
    ...
    volumes:
      - /var/log:/var/log/host_logs:ro
```

Now, from the host machine, you can invoke the ingestion CLI inside the container:
```bash
# Ingest Syslog
docker exec -it log_analyzer_web python src/cli.py ingest -f /var/log/host_logs/syslog -t syslog

# Ingest Auth log
docker exec -it log_analyzer_web python src/cli.py ingest -f /var/log/host_logs/auth.log -t auth

# Ingest Nginx Access log
docker exec -it log_analyzer_web python src/cli.py ingest -f /var/log/host_logs/nginx/access.log -t nginx-access
```

---

## 3. Automating Ingestion (Cron & Systemd)

To maintain real-time dashboards and run security alerts continuously, set up a cron job or systemd timer on the host to invoke the CLI script periodically.

### Setting up Cron
Add a cron configuration to execute ingestion every 5 minutes:
```cron
# Edit crontab
crontab -e

# Ingest logs every 5 minutes and run threat analyzer
*/5 * * * * docker exec -t log_analyzer_web python /app/src/cli.py ingest -f /var/log/host_logs/syslog -t syslog > /dev/null 2>&1
*/5 * * * * docker exec -t log_analyzer_web python /app/src/cli.py ingest -f /var/log/host_logs/auth.log -t auth > /dev/null 2>&1
*/5 * * * * docker exec -t log_analyzer_web python /app/src/cli.py ingest -f /var/log/host_logs/nginx/access.log -t nginx-access > /dev/null 2>&1
```

---

## 4. Logrotate Integration

On Linux, log files are periodically rotated (e.g., `syslog` is renamed to `syslog.1` and compressed). 

### How the Log Analyzer handles Log Rotations:
1. **Cursor Resetting**: The log ingester checks the size of the target log file. If the file size is less than the saved `last_position` (byte offset), the ingester identifies that the log file was rotated and resets its search pointer back to `0`.
2. **Post-Rotate Ingestion**: To ensure no log lines are missed during rotation, update the post-rotate hooks in `/etc/logrotate.d/` to trigger ingestion just before rotation occurs, or parse the old log file (`syslog.1`) once to clean up remaining lines.

Example logrotate configuration modification for Nginx (`/etc/logrotate.d/nginx`):
```text
/var/log/nginx/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    prerotate
        # Ingest access and error logs before rotation completes
        docker exec -t log_analyzer_web python /app/src/cli.py ingest -f /var/log/host_logs/nginx/access.log -t nginx-access
        docker exec -t log_analyzer_web python /app/src/cli.py ingest -f /var/log/host_logs/nginx/error.log -t nginx-error
    endscript
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 `cat /run/nginx.pid`
    endscript
}
```

---

## 5. Security & Hardening Checklist

- [ ] **Access Control**: Put the FastAPI dashboard behind an authentication layer (like basic auth middleware or an OAuth Proxy) or a Reverse Proxy (Nginx, Traefik) restricting traffic.
- [ ] **SSL/TLS**: Enable HTTPS on the reverse proxy layer. Never expose the dashboard port `8000` to public internet directly without SSL.
- [ ] **Database Network isolation**: Do not bind Postgres port `5432` to host interface `0.0.0.0` in production. Keep port binding restricted or omit it from `ports` in Compose entirely if only accessed internally by the `web` container.
- [ ] **Read-Only Volume Mounts**: Ensure all logs mounted from the host are mounted with `:ro` (read-only) options to prevent container processes from modifying/deleting security logs.
- [ ] **Non-root Container User**: By default, the app runs inside the container. Update the Dockerfile to use a dedicated non-privileged user (e.g. `USER appuser`) for added runtime protection in hardened environments.
