"""Google and GitHub dorking for target discovery.

Dorking turns a domain or org name into a *curated* list of search-engine and
GitHub code-search queries that surface things scanners never see: exposed
config files, credentials, leaked internal URLs, backups, and the repo
footprint of an org.

Two engines:

* **GitHub** — executed via the authenticated ``gh search code`` / ``gh search
  repos`` CLI (no scraping, respects GitHub auth/rate limits). This is fully
  programmatic and works out of the box when ``gh`` is installed + logged in.
* **Google** — constructs the dork query strings (the reusable, valuable part)
  and, when a terminal search CLI (``googler`` / ``ddgr``) is installed, runs
  them; otherwise returns the ready-to-open ``google.com/search?q=`` URLs so a
  human or the browser tool can follow them. Scraping Google directly is
  deliberately avoided (it is blocked and ToS-violating); the query *strings*
  are the deliverable.

Every dork targets the authorised scope only — the domain/org the agent was
pointed at.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from urllib.parse import quote_plus

GH_TIMEOUT = 60

# (label, query) — `{domain}` and `{org}` are substituted.
GOOGLE_DORKS: list[tuple[str, str]] = [
    ("exposed_directories", 'site:{domain} intitle:"index of"'),
    ("config_files", 'site:{domain} ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg | ext:txt | ext:ora | ext:ini'),
    ("database_files", 'site:{domain} ext:sql | ext:dbf | ext:mdb'),
    ("backup_files", 'site:{domain} ext:bkf | ext:bkp | ext:bak | ext:old | ext:backup'),
    ("login_pages", 'site:{domain} inurl:login | inurl:signin | inurl:admin'),
    ("exposed_docs", 'site:{domain} ext:doc | ext:docx | ext:odt | ext:pdf | ext:rtf | ext:sxw | ext:psw | ext:ppt | ext:pptx | ext:pps | ext:csv'),
    ("source_code", 'site:{domain} ext:php | ext:jsp | ext:asp | ext:aspx | ext:py | ext:rb | ext:pl | ext:js'),
    ("error_pages", 'site:{domain} intext:"sql syntax" | intext:"mysql_fetch" | intext:"ORA-" | intext:"syntax error"'),
    ("sensitive_paths", 'site:{domain} inurl:.env | inurl:config | inurl:wp-content | inurl:phpinfo'),
    ("leaked_credentials", 'site:{domain} intext:"password" filetype:txt | filetype:log | filetype:env'),
]

GITHUB_DORKS: list[tuple[str, str]] = [
    ("org_api_keys", 'org:{org} "api_key" OR "apiKey" OR "secret" OR "password"'),
    ("org_aws_keys", 'org:{org} "AKIA"'),
    ("org_private_keys", 'org:{org} "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY"'),
    ("org_env_files", 'org:{org} filename:.env'),
    ("org_config", 'org:{org} filename:config.json OR filename:web.config'),
    ("org_slack_tokens", 'org:{org} "xoxp-" OR "xoxb-"'),
    ("org_db_creds", 'org:{org} "postgresql://" OR "mysql://" OR "mongodb://" OR "redis://"'),
    ("domain_mentions", '"{domain}"'),
    ("domain_secrets", '"{domain}" "password" OR "secret" OR "token"'),
]


def _which(tool: str) -> bool:
    return shutil.which(tool) is not None


def build_google_dorks(domain: str) -> list[dict]:
    """Return the Google dork strings (with ready-to-open URLs) for a domain."""
    dorks = []
    for label, tmpl in GOOGLE_DORKS:
        q = tmpl.format(domain=domain)
        dorks.append({"label": label, "query": q,
                      "url": "https://www.google.com/search?q=" + quote_plus(q)})
    return dorks


def build_github_dorks(domain: str, org: str | None = None) -> list[dict]:
    """Return the GitHub dork strings for a domain/org."""
    org = org or domain.split(".")[0]
    dorks = []
    for label, tmpl in GITHUB_DORKS:
        dorks.append({"label": label, "query": tmpl.format(domain=domain, org=org)})
    return dorks


def run_github_dorks(domain: str, org: str | None = None, limit: int = 10) -> dict:
    """Execute GitHub dorks via the authenticated `gh` CLI.

    Returns hits grouped by dork label. Gracefully degrades to the query list
    when `gh` is missing or not authenticated.
    """
    dorks = build_github_dorks(domain, org)
    if not _which("gh"):
        return {"engine": "github", "available": False, "dorks": dorks,
                "hint": "install gh (https://cli.github.com) and `gh auth login`"}

    results: dict[str, list[dict]] = {}
    for d in dorks:
        hits: list[dict] = []
        try:
            p = subprocess.run(
                ["gh", "search", "code", d["query"], "--limit", str(limit),
                 "--json", "repository,path,url"],
                capture_output=True, text=True, timeout=GH_TIMEOUT,
                stdin=subprocess.DEVNULL,
            )
            if p.returncode == 0:
                hits = json.loads(p.stdout or "[]")
        except Exception:
            pass
        if hits:
            results[d["label"]] = hits
    return {"engine": "github", "available": True, "dorks": dorks, "results": results,
            "total_hits": sum(len(v) for v in results.values())}


def _run_googler(dorks: list[dict]) -> dict:
    """Run Google dorks through a terminal search CLI if one is installed."""
    engine = "googler" if _which("googler") else ("ddgr" if _which("ddgr") else None)
    if not engine:
        return {}
    results: dict[str, list[str]] = {}
    for d in dorks:
        cmd = [engine] if engine == "googler" else [engine]
        cmd += ["--json"] if engine == "googler" else ["--json"]
        cmd += ["-n", "5", d["query"]]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=GH_TIMEOUT, stdin=subprocess.DEVNULL)
            if p.returncode == 0 and p.stdout.strip():
                results[d["label"]] = [l for l in p.stdout.splitlines() if l.strip()]
        except Exception:
            continue
    return results


def run_google_dorks(domain: str) -> dict:
    """Run Google dorks via a CLI if present; otherwise return the query URLs."""
    dorks = build_google_dorks(domain)
    results = _run_googler(dorks)
    return {
        "engine": "google",
        "available": bool(results),
        "dorks": dorks,
        "results": results,
        "note": ("Ran via terminal search CLI." if results
                 else "No search CLI (googler/ddgr) — open the dork URLs manually "
                      "or in the browser tool."),
    }


def dork(domain: str, org: str | None = None, engine: str = "both") -> dict:
    """Run both engines (or one) for a domain; return a combined report."""
    out: dict = {"domain": domain, "github_dorks": build_github_dorks(domain, org),
                 "google_dorks": build_google_dorks(domain)}
    if engine in ("github", "both"):
        out["github"] = run_github_dorks(domain, org)
    if engine in ("google", "both"):
        out["google"] = run_google_dorks(domain)
    return out
