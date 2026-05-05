"""
guardian config - Manage Guardian configuration including AI provider API keys.

Provides a friendly way to set/show API keys and active provider without
hand-editing config/guardian.yaml.

Subcommands:
    guardian config set-key <provider>      Set API key for a provider
    guardian config set-provider <provider> Switch the active provider
    guardian config show                    Show current config (keys masked)
"""

import os
from pathlib import Path
from typing import Any, Dict, Optional

import typer
import yaml
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

console = Console()

config_app = typer.Typer(
    name="config",
    help="Manage Guardian configuration (API keys, provider, etc.)",
    no_args_is_help=True,
)

VALID_PROVIDERS = ["openai", "claude", "gemini", "openrouter"]
ENV_VAR_BY_PROVIDER = {
    "openai": "OPENAI_API_KEY",
    "claude": "ANTHROPIC_API_KEY",
    "gemini": "GOOGLE_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}
DEFAULT_CONFIG_PATH = Path("config/guardian.yaml")


def _load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        console.print(f"[yellow]Config file not found at {path} - creating new one[/yellow]")
        return {"ai": {"provider": "openai"}}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _save_config(path: Path, config: Dict[str, Any]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, sort_keys=False, default_flow_style=False)


def _mask(value: Optional[str]) -> str:
    if not value:
        return "[dim](not set)[/dim]"
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * 8}{value[-4:]}"


def _resolved_key(config: Dict[str, Any], provider: str) -> Optional[str]:
    """Mirror the providers' resolution: config first, then env var."""
    cfg_key = config.get("ai", {}).get(provider, {}).get("api_key")
    if cfg_key:
        return cfg_key
    return os.environ.get(ENV_VAR_BY_PROVIDER[provider])


@config_app.command("set-key")
def set_key(
    provider: str = typer.Argument(
        ...,
        help=f"Provider to set the key for: {', '.join(VALID_PROVIDERS)}",
    ),
    key: Optional[str] = typer.Option(
        None,
        "--key",
        "-k",
        help="API key value (omit to be prompted securely)",
    ),
    config_file: Path = typer.Option(
        DEFAULT_CONFIG_PATH,
        "--config",
        "-c",
        help="Configuration file path",
    ),
):
    """Set the API key for an AI provider in the config file.

    The key is written to config/guardian.yaml under ai.<provider>.api_key.
    Provider env vars (e.g. OPENAI_API_KEY) still work and override nothing -
    config-file keys take precedence over env vars.
    """
    if provider not in VALID_PROVIDERS:
        console.print(
            f"[bold red]Error:[/bold red] Invalid provider '{provider}'. "
            f"Must be one of: {', '.join(VALID_PROVIDERS)}"
        )
        raise typer.Exit(1)

    if not key:
        key = Prompt.ask(
            f"Enter API key for [bold cyan]{provider}[/bold cyan]",
            password=True,
        )
    if not key.strip():
        console.print("[bold red]Error:[/bold red] Empty key, aborting")
        raise typer.Exit(1)

    config = _load_config(config_file)
    config.setdefault("ai", {}).setdefault(provider, {})["api_key"] = key
    _save_config(config_file, config)

    console.print(
        f"[green]OK[/green] Saved {provider} key ({_mask(key)}) to {config_file}"
    )
    console.print(
        f"[dim]Tip: run 'guardian config set-provider {provider}' to make it active[/dim]"
    )


@config_app.command("set-provider")
def set_provider(
    provider: str = typer.Argument(
        ...,
        help=f"Provider to activate: {', '.join(VALID_PROVIDERS)}",
    ),
    config_file: Path = typer.Option(
        DEFAULT_CONFIG_PATH,
        "--config",
        "-c",
        help="Configuration file path",
    ),
):
    """Set the active AI provider in the config file."""
    if provider not in VALID_PROVIDERS:
        console.print(
            f"[bold red]Error:[/bold red] Invalid provider '{provider}'. "
            f"Must be one of: {', '.join(VALID_PROVIDERS)}"
        )
        raise typer.Exit(1)

    config = _load_config(config_file)
    config.setdefault("ai", {})["provider"] = provider
    _save_config(config_file, config)

    key = _resolved_key(config, provider)
    if not key:
        env_var = ENV_VAR_BY_PROVIDER[provider]
        console.print(
            f"[yellow]Warning:[/yellow] No API key found for {provider} in "
            f"config or {env_var}. Run 'guardian config set-key {provider}'."
        )

    console.print(f"[green]OK[/green] Active provider set to '{provider}' in {config_file}")


@config_app.command("show")
def show(
    config_file: Path = typer.Option(
        DEFAULT_CONFIG_PATH,
        "--config",
        "-c",
        help="Configuration file path",
    ),
):
    """Show the current config (API keys masked)."""
    config = _load_config(config_file)
    ai_cfg = config.get("ai", {})
    active = ai_cfg.get("provider", "(unset)")

    table = Table(title=f"Guardian Config - {config_file}")
    table.add_column("Provider", style="cyan")
    table.add_column("Active", justify="center")
    table.add_column("Model", style="white")
    table.add_column("Config Key", style="white")
    table.add_column("Env Var", style="white")
    table.add_column("Resolved", style="white")

    for provider in VALID_PROVIDERS:
        provider_cfg = ai_cfg.get(provider, {}) or {}
        env_var = ENV_VAR_BY_PROVIDER[provider]
        cfg_key = provider_cfg.get("api_key")
        env_key = os.environ.get(env_var)
        resolved = cfg_key or env_key
        table.add_row(
            provider,
            "[bold green]*[/bold green]" if provider == active else "",
            str(provider_cfg.get("model", "")) or "[dim](default)[/dim]",
            _mask(cfg_key),
            _mask(env_key),
            "[green]ok[/green]" if resolved else "[red]missing[/red]",
        )

    console.print(table)
    console.print(f"\n[bold]Active provider:[/bold] {active}")
