import asyncio
import os
import sys
import typer
from typing import Optional
from rich.console import Console

# Adjust path if running directly
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.database import init_db, AsyncSessionLocal
from src.analyzer import LogIngester, LogAnalyzer

app = typer.Typer(help="Linux Log Analyzer SRE Command Line Utility")
console = Console()

def async_command(f):
    import functools
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        return asyncio.run(f(*args, **kwargs))
    return wrapper

@app.command("ingest")
@async_command
async def ingest(
    file_path: str = typer.Option(..., "--file", "-f", help="Path to the log file to ingest"),
    log_type: str = typer.Option(
        ..., "--type", "-t", help="Log type (syslog, auth, nginx-access, nginx-error)"
    )
):
    """
    Ingests a log file starting from the last parsed offset.
    Also triggers a retrospective analytics/security sweep on recent logs.
    """
    if log_type not in ["syslog", "auth", "nginx-access", "nginx-error"]:
        console.print(f"[bold red]Error:[/bold red] Invalid log type '{log_type}'. Must be one of: syslog, auth, nginx-access, nginx-error.")
        raise typer.Exit(code=1)

    if not os.path.exists(file_path):
        console.print(f"[bold red]Error:[/bold red] File not found: '{file_path}'")
        raise typer.Exit(code=1)

    console.print(f"[bold blue]Initializing database schema if not exists...[/bold blue]")
    await init_db()

    console.print(f"[bold blue]Processing {log_type} log file: {file_path}...[/bold blue]")
    
    async with AsyncSessionLocal() as session:
        try:
            ingester = LogIngester()
            count = await ingester.ingest_file(session, file_path, log_type)
            console.print(f"[bold green]Success:[/bold green] Ingested {count} new log lines.")
            
            # Auto trigger analytics sweep
            console.print(f"[bold blue]Running security & anomaly sweeps on recent logs...[/bold blue]")
            alerts = await LogAnalyzer.run_analysis_sweep(session)
            if alerts:
                console.print(f"[bold yellow]Warning:[/bold yellow] Flagged {len(alerts)} suspicious security/anomaly events during the sweep.")
            else:
                console.print(f"[bold green]Security sweep clear: no new anomalies flagged.[/bold green]")
        except Exception as e:
            console.print(f"[bold red]Ingestion failed:[/bold red] {e}")
            raise typer.Exit(code=1)


@app.command("analyze")
@async_command
async def analyze():
    """
    Runs a retrospective analysis sweep on database tables to detect brute-force and anomalies.
    """
    console.print("[bold blue]Running analysis & threat detection sweep...[/bold blue]")
    async with AsyncSessionLocal() as session:
        try:
            alerts = await LogAnalyzer.run_analysis_sweep(session)
            console.print(f"[bold green]Analysis complete.[/bold green] Found {len(alerts)} new anomalies.")
        except Exception as e:
            console.print(f"[bold red]Analysis failed:[/bold red] {e}")
            raise typer.Exit(code=1)


@app.command("report")
@async_command
async def report(
    format_type: str = typer.Option(
        "terminal", "--format", "-f", help="Report output format (terminal, json, html)"
    ),
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="Filepath for saving the report (required for html and json)"
    )
):
    """
    Generates system performance, errors, security, and traffic reports.
    """
    format_type = format_type.lower()
    if format_type not in ["terminal", "json", "html"]:
        console.print("[bold red]Error:[/bold red] Format must be one of: terminal, json, html")
        raise typer.Exit(code=1)

    if format_type in ["json", "html"] and not output:
        console.print("[bold red]Error:[/bold red] --output / -o file path is required for json and html formats.")
        raise typer.Exit(code=1)

    async with AsyncSessionLocal() as session:
        try:
            summary = await LogAnalyzer.get_summary(session)
            errors = await LogAnalyzer.get_errors(session)
            security = await LogAnalyzer.get_security_report(session)
            traffic = await LogAnalyzer.get_traffic_report(session)
            
            data = {
                "summary": summary,
                "errors": errors,
                "security": security,
                "traffic": traffic
            }

            if format_type == "terminal":
                term_report = LogAnalyzer.generate_terminal_report(data)
                console.print(term_report)
            elif format_type == "json":
                LogAnalyzer.generate_json_report(data, output)
                console.print(f"[bold green]Report saved to JSON:[/bold green] {output}")
            elif format_type == "html":
                LogAnalyzer.generate_html_report(data, output)
                console.print(f"[bold green]Report saved to HTML:[/bold green] {output}")

        except Exception as e:
            console.print(f"[bold red]Report generation failed:[/bold red] {e}")
            raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
