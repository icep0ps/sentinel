from __future__ import annotations
import json as _json
import subprocess
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TaskProgressColumn
from rich.prompt import Confirm

from sentinel.ui.banner import print_banner
from sentinel.ui.progress import spinner
from sentinel.ui.tables import print_updates_table, print_audit_table, print_analysis_table
from sentinel.ui.panels import print_aur_review
from sentinel.core.updates import fetch_updates
from sentinel.core.changelog import get_changelog, get_links
from sentinel.core.security import run_arch_audit, get_audit_map
from sentinel.core.aur import get_aur_info
from sentinel.llm.gemini import generate
from sentinel.llm.prompts import AUR_PROMPT, AUDIT_PROMPT, BATCH_UPDATE_PROMPT
from sentinel.llm.parser import parse_audit, parse_batch
from sentinel.models import Analysis
from sentinel.utils.version import calculate_risk, auto_summary
from sentinel.utils.shell import run as sh_run, available as sh_available
from sentinel.utils.logger import set_verbose

app = typer.Typer(help="Arch Linux Update Intelligence CLI")
console = Console()

AI = Annotated[bool, typer.Option("--ai", help="Enable Gemini AI summaries")]
JSON = Annotated[bool, typer.Option("--json", help="Output as JSON")]


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v")) -> None:
    if verbose:
        set_verbose()


def _notify(analyses: list[Analysis]) -> None:
    """Send notify-send or terminal bell for HIGH/CRITICAL packages."""
    bad = [a for a in analyses if a.risk in ("HIGH", "CRITICAL")]
    if not bad:
        return
    names = ", ".join(a.package for a in bad)
    msg = f"{len(bad)} high-risk update(s): {names}"
    if sh_available("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", "Sentinel", msg], check=False)
    else:
        console.print("\a", end="")  # terminal bell


def _collect_analyses(updates: list, ai: bool) -> list[Analysis]:
    """Fetch CVEs, changelogs, optionally call Gemini, return Analysis list."""
    all_cves: dict[str, list] = {}
    pkg_data: list[str] = []
    audit_map = get_audit_map()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning…", total=len(updates) + (1 if ai else 0))
        for u in updates:
            progress.update(task, description=f"Checking {u.name}…")
            cves = audit_map[u.name].cves if u.name in audit_map else []
            all_cves[u.name] = cves
            if ai:
                changelog = get_changelog(u.name, u.available)
                cve_text = "\n".join(f"{c.id}: {c.description}" for c in cves) or "None"
                pkg_data.append(
                    f"Package: {u.name}\nOld: {u.current}\nNew: {u.available}\n"
                    f"CVEs: {cve_text}\nChangelog: {changelog or 'Not available.'}"
                )
            progress.advance(task)

        if ai:
            progress.update(task, description="Analysing with Gemini…")
            raw = generate(BATCH_UPDATE_PROMPT.format(packages="\n\n".join(pkg_data)))
            analyses = parse_batch(updates, raw)
            progress.advance(task)
        else:
            analyses = [
                Analysis(package=u.name, current=u.current, available=u.available,
                         risk="UNKNOWN", cves=[], summary="", important_changes=[], recommendation="")
                for u in updates
            ]

    update_map = {u.name: u for u in updates}
    for a in analyses:
        u = update_map[a.package]
        a.cves = all_cves.get(a.package, [])
        a.links = get_links(a.package, a.available, u.repo)
        a.risk = calculate_risk(u.current, u.available, a.cves)  # type: ignore[assignment]
        if not ai:
            a.summary = auto_summary(u.current, u.available, a.cves)

    return analyses


@app.command()
def check(ai: AI = False, json: JSON = False) -> None:
    """Analyse all pending updates."""
    print_banner()

    with spinner("Checking repositories…"):
        updates = fetch_updates()

    if not updates:
        console.print("[green]✓ System is up to date.[/green]")
        raise typer.Exit()

    console.print(f"\n[green]✓ {len(updates)} package(s) found[/green]\n")
    analyses = _collect_analyses(updates, ai)
    _notify(analyses)

    if json:
        console.print_json(_json.dumps([{
            "package": a.package, "current": a.current, "available": a.available,
            "risk": a.risk, "cves": [c.id for c in a.cves],
            "summary": a.summary, "links": a.links,
        } for a in analyses]))
    else:
        print_analysis_table(analyses)
        console.print()

        if ai:
            # Overall AI summary
            with spinner("Generating overall summary…"):
                pkg_summary = ", ".join(f"{a.package} ({a.risk})" for a in analyses)
                raw = generate(AUDIT_PROMPT.format(packages=pkg_summary))
                assessment = parse_audit(raw)
            console.print(f"[bold]Overall:[/bold] {assessment.get('summary', '')}\n")


@app.command()
def package(
    name: str = typer.Argument(..., help="Package name to review"),
    ai: AI = False,
    json: JSON = False,
) -> None:
    """Security review a single package (AUR or official)."""
    print_banner()

    with spinner(f"Fetching info for {name}…"):
        aur_info = get_aur_info(name)
        audit_map = get_audit_map()
        cves = audit_map[name].cves if name in audit_map else []

    result: dict = {}
    if ai:
        with spinner("Running Gemini analysis…"):
            cve_text = "\n".join(f"{c.id}: {c.description}" for c in cves) or "None"
            if aur_info:
                prompt = AUR_PROMPT.format(
                    package=aur_info.name, maintainer=aur_info.maintainer,
                    votes=aur_info.votes, popularity=aur_info.popularity,
                    out_of_date=aur_info.out_of_date,
                    issues=", ".join(aur_info.pkgbuild_issues) or "None",
                    cves=cve_text,
                )
            else:
                prompt = BATCH_UPDATE_PROMPT.format(
                    packages=f"Package: {name}\nOld: installed\nNew: latest\nCVEs: {cve_text}\nChangelog: Not available."
                )
            raw = generate(prompt)
            result = parse_audit(raw)

    if json:
        out: dict = {"package": name, "cves": [c.id for c in cves]}
        if aur_info:
            out.update({"maintainer": aur_info.maintainer, "votes": aur_info.votes,
                        "out_of_date": aur_info.out_of_date, "pkgbuild_issues": aur_info.pkgbuild_issues})
        if result:
            out.update(result)
        console.print_json(_json.dumps(out))
    elif aur_info:
        print_aur_review(aur_info, result)
    else:
        console.print(f"\n [bold]{name}[/bold] (official repo)\n")
        if cves:
            for c in cves:
                console.print(f"  [red]✗ {c.id}[/red]  {c.description}")
        else:
            console.print("  [green]✓ No known CVEs[/green]")
        if result.get("summary"):
            console.print(f"\n  {result['summary']}\n")


@app.command()
def audit(ai: AI = False, json: JSON = False) -> None:
    """Audit currently installed packages for known vulnerabilities."""
    print_banner()

    with spinner("Running arch-audit…"):
        results = run_arch_audit()

    if not results:
        console.print("[green]✓ No vulnerable packages found.[/green]")
        raise typer.Exit()

    console.print(f"\n[red]✗ {len(results)} vulnerable package(s)[/red]\n")

    if json:
        console.print_json(_json.dumps([{
            "package": r.package, "version": r.version,
            "risk": r.risk, "cves": [c.id for c in r.cves],
        } for r in results]))
        raise typer.Exit()

    print_audit_table(results)
    console.print()

    # Notify for high/critical
    _notify([Analysis(package=r.package, current=r.version, available=r.version,  # type: ignore[arg-type]
                      risk=r.risk, cves=r.cves, summary="", important_changes=[], recommendation="")
             for r in results])

    if ai:
        with spinner("Running Gemini assessment…"):
            pkg_summary = ", ".join(
                f"{r.package} ({r.risk}: {', '.join(c.id for c in r.cves)})" for r in results
            )
            raw = generate(AUDIT_PROMPT.format(packages=pkg_summary))
            assessment = parse_audit(raw)
        console.print(f"[bold]Overall Risk:[/bold] {assessment.get('overall_risk', '')}")
        console.print(f"\n{assessment.get('summary', '')}\n")
        for rec in assessment.get("recommendations", []):
            console.print(f"  • {rec}")
        console.print()


@app.command()
def update(ai: AI = False) -> None:
    """Review pending updates then confirm pacman -Syu."""
    print_banner()

    with spinner("Checking repositories…"):
        updates = fetch_updates()

    if not updates:
        console.print("[green]✓ Nothing to update.[/green]")
        raise typer.Exit()

    console.print(f"\n[green]✓ {len(updates)} package(s) found[/green]\n")
    analyses = _collect_analyses(updates, ai)
    _notify(analyses)
    print_analysis_table(analyses)
    console.print()

    security_hits = sum(1 for a in analyses if a.cves)
    major_bumps = sum(1 for a in analyses if a.risk == "MEDIUM" and not a.cves)

    console.print(f"  [bold]Packages[/bold]        {len(updates)}")
    console.print(f"  [bold]Security Issues[/bold]  {security_hits}")
    console.print(f"  [bold]Major Changes[/bold]   {major_bumps}\n")

    if not Confirm.ask("Proceed with update?", default=True):
        console.print("[dim]Aborted.[/dim]")
        raise typer.Exit()

    console.print()
    sh_run(["sudo", "pacman", "-Syu"], interactive=True)
