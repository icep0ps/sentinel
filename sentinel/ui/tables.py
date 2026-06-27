from __future__ import annotations
from rich.console import Console
from rich.table import Table
from sentinel.models import AuditResult
from sentinel.ui.theme import risk_color, repo_color

console = Console()


def print_updates_table(updates: list) -> None:
    t = Table(show_header=True, header_style="bold", box=None, padding=(0, 1))
    t.add_column("Package", style="bold")
    t.add_column("Current", style="dim")
    t.add_column("Available")
    t.add_column("Repo")
    for u in updates:
        color = repo_color(u.repo)
        t.add_row(u.name, u.current, u.available, f"[{color}]{u.repo}[/{color}]")
    console.print(t)


def print_analysis_table(analyses: list) -> None:
    t = Table(show_header=True, header_style="bold", box=None, padding=(0, 2))
    t.add_column("Package", style="bold", no_wrap=True)
    t.add_column("Current", style="dim", no_wrap=True)
    t.add_column("Available", no_wrap=True)
    t.add_column("Risk", no_wrap=True)
    t.add_column("CVEs", no_wrap=True)
    t.add_column("Summary", no_wrap=True, max_width=32)
    t.add_column("Links")
    for a in analyses:
        color = risk_color(a.risk)
        cve_str = ", ".join(c.id for c in a.cves) if a.cves else "[green]✓[/green]"
        summary = a.important_changes[0] if a.important_changes else (a.summary or "—")
        if len(summary) > 32:
            summary = summary[:29] + "…"
        links_str = "  ".join(f"[link={l}]{_link_label(l)}[/link]" for l in a.links) if a.links else "—"
        t.add_row(
            a.package, a.current, a.available,
            f"[{color}]{a.risk}[/{color}]",
            cve_str,
            summary,
            links_str,
        )
    console.print(t)


def _link_label(url: str) -> str:
    if "github.com" in url and "/releases/" in url:
        return "release"
    if "archlinux.org" in url:
        return "pkg"
    return "link"


def print_audit_table(results: list[AuditResult]) -> None:
    t = Table(show_header=True, header_style="bold", box=None, padding=(0, 1))
    t.add_column("Package", style="bold")
    t.add_column("Fixed In", style="dim")
    t.add_column("Risk")
    t.add_column("CVEs", no_wrap=True)
    t.add_column("CVSS", no_wrap=True)
    t.add_column("Type", no_wrap=True, max_width=30)
    t.add_column("Links")
    for r in results:
        color = risk_color(r.risk)
        cve_count = f"{len(r.cves)} CVE(s)" if r.cves else "—"
        scores = [c.cvss for c in r.cves if c.cvss is not None]
        cvss_str = f"{max(scores):.1f}" if scores else "—"
        types = ", ".join(dict.fromkeys(c.description for c in r.cves if c.description)) or "—"
        if len(types) > 30:
            types = types[:27] + "…"
        advisory_url = f"https://security.archlinux.org/package/{r.package}"
        links = f"[link={advisory_url}]advisory[/link]"
        if r.cves:
            nvd_url = f"https://nvd.nist.gov/vuln/detail/{r.cves[0].id}"
            links += f"  [link={nvd_url}]nvd[/link]"
        t.add_row(r.package, r.version, f"[{color}]{r.risk}[/{color}]",
                  cve_count, cvss_str, types, links)
    console.print(t)
