"""Command-line interface (Typer + Rich)."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from im_gateway.app import build_app
from im_gateway.config.loader import load_settings
from im_gateway.config.secrets import generate_master_key
from im_gateway.observability.logging import configure_logging

app = typer.Typer(help="IM Agent Gateway control CLI")
console = Console()


@app.command()
def profiles(
    show_details: bool = typer.Option(False, "--details", help="Show profile descriptions"),
) -> None:
    """List available headless agent profiles."""
    cfg = load_settings()
    configure_logging(level=cfg.log_level, fmt="console")
    from im_gateway.agent.profiles import ProfileRegistry

    reg = ProfileRegistry(extra_file=cfg.agent_profiles_file)
    table = Table(title="Headless Agent Profiles")
    table.add_column("Name", style="cyan")
    table.add_column("Command")
    if show_details:
        table.add_column("Description")
    for name in reg.names():
        p = reg.get(name)
        row = [("*" if name == cfg.agent_provider else " ") + name, " ".join(p.command)]
        if show_details:
            row.append(p.description + (" [DEPRECATED]" if p.deprecated else ""))
        table.add_row(*row)
    console.print(table)


@app.command()
def keygen() -> None:
    """Generate a new master key for IMGW_MASTER_KEY."""
    console.print("[bold]IMGW_MASTER_KEY[/bold] =")
    console.print(generate_master_key())


@app.command()
def check() -> None:
    """Validate configuration without starting the server."""
    cfg = load_settings()
    console.print("[green]配置校验通过[/green]")
    console.print(f"  agent_provider = {cfg.agent_provider}")
    console.print(f"  storage_backend = {cfg.storage_backend.value}")
    console.print(f"  environment = {cfg.environment}")
    console.print(f"  secrets = {cfg.secret_fingerprint()}")


@app.command()
def serve(
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Start the gateway HTTP server."""
    import uvicorn

    cfg = load_settings()
    uvicorn.run(
        build_app(cfg),
        host=host or cfg.host,
        port=port or cfg.port,
    )


if __name__ == "__main__":
    app()
