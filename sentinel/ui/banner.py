from __future__ import annotations
from rich.console import Console
from rich.panel import Panel
from sentinel import __version__

console = Console()


def print_banner() -> None:
    console.print(Panel(
        f"[bold cyan]Sentinel v{__version__}[/bold cyan]\n"
        "[dim]Arch Linux Update Intelligence[/dim]",
        expand=False,
        border_style="cyan",
        padding=(1, 4),
    ))
