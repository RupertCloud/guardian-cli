"""
guardian rupert - Run Rupert Security comprehensive assessment

Rupert Security is Guardian's flagship assessment mode: an AI-orchestrated,
end-to-end security audit that combines reconnaissance, web testing,
network testing, and vulnerability scanning into a single command.
"""

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.workflow import WorkflowEngine
from core.rupert_agent import DEPTH_PRESETS
from utils.helpers import load_config

console = Console()

VALID_PROVIDERS = ["gemini", "openai", "claude", "openrouter"]
VALID_DEPTHS = list(DEPTH_PRESETS.keys())


def rupert_command(
    target: str = typer.Option(
        ...,
        "--target",
        "-t",
        help="Target to assess (domain, IP, or URL)",
    ),
    depth: str = typer.Option(
        "standard",
        "--depth",
        "-d",
        help=f"Assessment depth: {', '.join(VALID_DEPTHS)}",
    ),
    target_type: str = typer.Option(
        "unknown",
        "--target-type",
        help="Target type hint (web, network, domain, api, unknown)",
    ),
    config_file: Path = typer.Option(
        "config/guardian.yaml",
        "--config",
        "-c",
        help="Configuration file path",
    ),
    model: str = typer.Option(
        None,
        "--model",
        "-m",
        help="Override AI model",
    ),
    provider: str = typer.Option(
        None,
        "--provider",
        "-p",
        help=f"Override AI provider ({', '.join(VALID_PROVIDERS)})",
    ),
    show_plan: bool = typer.Option(
        False,
        "--show-plan",
        help="Show the depth preset plan without running the assessment",
    ),
):
    """
    Run Rupert Security - Guardian's flagship comprehensive security assessment.

    Rupert orchestrates the full Guardian agent stack to deliver an end-to-end
    security audit with an executive-grade verdict at the end.

    Example:
        guardian rupert --target example.com --depth standard
        guardian rupert -t 10.0.0.1 -d deep --target-type network
    """
    if depth not in VALID_DEPTHS:
        console.print(
            f"[bold red]Error:[/bold red] Invalid depth '{depth}'. "
            f"Must be one of: {', '.join(VALID_DEPTHS)}"
        )
        raise typer.Exit(1)

    _print_intro(target, depth, target_type)

    if show_plan:
        _show_depth_plan(depth)
        return

    config = load_config(str(config_file))

    if provider:
        if provider not in VALID_PROVIDERS:
            console.print(
                f"[bold red]Error:[/bold red] Invalid provider '{provider}'. "
                f"Must be one of: {', '.join(VALID_PROVIDERS)}"
            )
            raise typer.Exit(1)
        config.setdefault("ai", {})["provider"] = provider
        console.print(f"[dim]Using provider override: {provider}[/dim]")

    if model:
        config.setdefault("ai", {})["model"] = model
        console.print(f"[dim]Using model override: {model}[/dim]")

    try:
        engine = WorkflowEngine(config, target)
        results = asyncio.run(
            engine.run_rupert_security(depth=depth, target_type=target_type)
        )
        _print_results(results)
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        raise typer.Exit(1)


def _print_intro(target: str, depth: str, target_type: str):
    """Print the Rupert intro panel."""
    body = (
        f"[bold]Target:[/bold] {target}\n"
        f"[bold]Depth:[/bold] {depth} - {DEPTH_PRESETS[depth]['description']}\n"
        f"[bold]Target Type:[/bold] {target_type}"
    )
    console.print(
        Panel(
            body,
            title="[bold red]Rupert Security[/bold red]",
            subtitle="Guardian's flagship AI-orchestrated assessment",
            border_style="red",
        )
    )


def _show_depth_plan(depth: str):
    """Display the depth preset plan without running anything."""
    preset = DEPTH_PRESETS[depth]

    table = Table(title=f"Rupert Security Plan - depth: {depth}")
    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Description", preset["description"])
    table.add_row("Phases", " -> ".join(preset["phases"]))
    table.add_row("Max Steps", str(preset["max_steps"]))

    console.print(table)


def _print_results(results: dict):
    """Render the Rupert verdict and run summary."""
    console.print("\n[bold green]Rupert Security assessment completed[/bold green]\n")

    summary = Table(title="Run Summary")
    summary.add_column("Field", style="cyan")
    summary.add_column("Value", style="white")
    summary.add_row("Status", str(results.get("status", "unknown")))
    summary.add_row("Depth", str(results.get("depth", "")))
    summary.add_row("Findings", str(results.get("findings", 0)))
    summary.add_row("Session ID", str(results.get("session_id", "")))
    console.print(summary)

    verdict = results.get("verdict") or {}
    risk = verdict.get("risk_rating", "UNKNOWN")
    risk_color = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFORMATIONAL": "cyan",
    }.get(risk, "white")

    console.print(
        Panel(
            verdict.get("verdict", "No verdict produced"),
            title=f"[{risk_color}]Rupert Verdict - Risk: {risk}[/{risk_color}]",
            border_style=risk_color,
        )
    )
