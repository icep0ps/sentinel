# Sentinel

Arch Linux Update Intelligence CLI — powered by Gemini.

Sentinel analyses pending updates and audits installed packages for known vulnerabilities. It uses `checkupdates`, `arch-audit`, the OSV and NVD APIs for factual security data, and optionally Gemini AI for natural-language summaries.

## Requirements

- Arch Linux
- `pacman`, `checkupdates` (from `pacman-contrib`), `arch-audit`
- Python 3.11+
- Gemini API key (only needed for `--ai` flag)

```bash
sudo pacman -S pacman-contrib arch-audit
```

## Install

```bash
git clone https://github.com/icep0ps/sentinel.git
cd sentinel
cp .env.example .env
# edit .env and add your GEMINI_API_KEY
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Configuration

`.env` supports the following variables:

| Variable | Default | Description |
|---|---|---|
| `GEMINI_API_KEY` | — | Required for `--ai` flag |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Any model from `generativelanguage.googleapis.com` |
| `GITHUB_TOKEN` | — | Optional, increases GitHub API rate limits |
| `CACHE_TTL` | `3600` | Cache lifetime in seconds |

Get a free Gemini API key at [aistudio.google.com/apikey](https://aistudio.google.com/apikey).

## Commands

| Command | Description |
|---|---|
| `sentinel check` | Analyse all pending updates |
| `sentinel check --ai` | Analyse with Gemini AI summaries |
| `sentinel check --json` | Output as JSON |
| `sentinel package <name>` | Security review a single package (AUR or official) |
| `sentinel audit` | Audit installed packages for known CVEs |
| `sentinel audit --ai` | Audit with Gemini overall assessment |
| `sentinel update` | Show analysis table then confirm `sudo pacman -Syu` |
| `sentinel update --ai` | Same with Gemini summaries |

AI is **off by default**. Add `--ai` to any command to enable Gemini summaries.

Notifications via `notify-send` (or terminal bell fallback) fire automatically when HIGH or CRITICAL risk packages are detected.

## Example Output

```
✓ 14 package(s) found

  Package          Current     Available   Risk    CVEs  Summary          Links
  systemd          261-1       261.1-1     LOW     ✓     Bug fixes        pkg
  vim              9.2.0699-1  9.2.0735-1  LOW     ✓     Bug fixes        pkg  release
  linux            6.11-1      6.12-1      MEDIUM  ✓     Major release    pkg
```

```
✗ 3 vulnerable package(s)

  Package   Fixed In  Risk    CVEs      CVSS  Type                    Links
  pam       —         HIGH    1 CVE(s)  7.8   arbitrary filesystem…   advisory  nvd
  openssl   —         MEDIUM  2 CVE(s)  5.3   arbitrary command ex…   advisory  nvd
```

## Shell Completions

```bash
sentinel --install-completion bash
sentinel --install-completion zsh
sentinel --install-completion fish
```

Print without installing:

```bash
sentinel --show-completion zsh
```
