from __future__ import annotations
from rich.console import Console
from rich.rule import Rule
from rich.text import Text
from sentinel.models import Analysis, AURInfo
from sentinel.ui.theme import risk_color

console = Console()


def print_analysis(a: Analysis) -> None:
    console.print(Rule(style="dim"))
    console.print(f"\n [bold]{a.package}[/bold]")
    console.print(f"\n  [dim]Current[/dim]    {a.current}")
    console.print(f"  [dim]Available[/dim]  {a.available}")

    console.print("\n [bold]Security[/bold]")
    if a.cves:
        for cve in a.cves:
            console.print(f"  [red]✗ {cve.id}[/red]  {cve.description}")
    else:
        console.print("  [green]✓ No known CVEs[/green]")

    if a.important_changes:
        console.print("\n [bold]Summary[/bold]")
        for change in a.important_changes:
            console.print(f"  • {change}")

    color = risk_color(a.risk)
    console.print(f"\n [bold]Risk[/bold]")
    console.print(f"  [{color}]{a.risk}[/{color}]")

    if a.recommendation:
        console.print(f"\n [bold]Recommendation[/bold]")
        console.print(f"  {a.recommendation}\n")


def print_aur_review(info: AURInfo, analysis: dict) -> None:
    console.print(Rule(style="dim"))
    console.print(f"\n [bold]{info.name}[/bold]")
    console.print(f"\n  [dim]Repository[/dim]    AUR")
    console.print(f"  [dim]Maintainer[/dim]    {info.maintainer}")
    console.print(f"  [dim]Last Updated[/dim]  {info.last_updated}")
    console.print(f"  [dim]Votes[/dim]         {info.votes}")
    console.print(f"  [dim]Out of Date[/dim]   {'[red]Yes[/red]' if info.out_of_date else '[green]No[/green]'}")

    console.print("\n [bold]PKGBUILD Analysis[/bold]")
    if info.pkgbuild_issues:
        for issue in info.pkgbuild_issues:
            console.print(f"  [yellow]⚠ {issue}[/yellow]")
    else:
        console.print("  [green]✓ No suspicious install hooks[/green]")
        console.print("  [green]✓ Sources use HTTPS[/green]")
        console.print("  [green]✓ Checksums verified[/green]")
        console.print("  [green]✓ No curl | bash patterns[/green]")

    risk = analysis.get("risk", "UNKNOWN")
    color = risk_color(risk)
    console.print(f"\n [bold]Summary[/bold]\n  {analysis.get('summary', '')}")
    console.print(f"\n [bold]Risk[/bold]\n  [{color}]{risk}[/{color}]")
    console.print(f"\n [bold]Recommendation[/bold]\n  {analysis.get('recommendation', '')}\n")
