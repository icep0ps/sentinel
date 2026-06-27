from __future__ import annotations

UPDATE_PROMPT = """\
You are an Arch Linux package analyst. Summarize the following update.

Package: {package}
Old Version: {old}
New Version: {new}
GitHub Release Notes:
{release_notes}
Known CVEs:
{cves}

Output JSON only:
{{"summary":"","risk":"LOW|MEDIUM|HIGH|CRITICAL","important_changes":[],"recommendation":""}}"""

AUR_PROMPT = """\
You are an Arch Linux security analyst reviewing an AUR package.

Package: {package}
Maintainer: {maintainer}
Votes: {votes}
Popularity: {popularity}
Out of Date: {out_of_date}
PKGBUILD Issues: {issues}
Known CVEs: {cves}

Output JSON only:
{{"summary":"","risk":"LOW|MEDIUM|HIGH|CRITICAL","recommendation":""}}"""

BATCH_UPDATE_PROMPT = """\
You are an Arch Linux package analyst. Analyse the following pending updates and return a JSON array — one object per package, in the same order.

Keep "summary" to 5 words maximum (e.g. "Bug fixes and stability improvements").

{packages}

Output a JSON array only:
[{{"package":"","summary":"","risk":"LOW|MEDIUM|HIGH|CRITICAL","important_changes":[],"recommendation":""}}]"""

AUDIT_PROMPT = """\
You are an Arch Linux system security analyst. Given the following vulnerable packages,
provide a concise overall system security assessment.

Packages: {packages}

Output JSON only:
{{"summary":"","overall_risk":"LOW|MEDIUM|HIGH|CRITICAL","recommendations":[]}}"""
