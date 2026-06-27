from __future__ import annotations
from dataclasses import dataclass, field
from typing import Literal

Risk = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]


@dataclass
class CVE:
    id: str
    description: str
    cvss: float | None = None


@dataclass
class PackageUpdate:
    name: str
    current: str
    available: str
    repo: str = "extra"


@dataclass
class AURInfo:
    name: str
    maintainer: str
    last_updated: str
    votes: int
    popularity: float
    out_of_date: bool
    pkgbuild_issues: list[str] = field(default_factory=list)


@dataclass
class Analysis:
    package: str
    current: str
    available: str
    risk: Risk
    cves: list[CVE]
    summary: str
    important_changes: list[str]
    recommendation: str
    links: list[str] = field(default_factory=list)


@dataclass
class AuditResult:
    package: str
    version: str
    cves: list[CVE]
    risk: Risk
