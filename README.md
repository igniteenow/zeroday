# zeroday

An **autonomous, end-to-end web application pentest agent**. One command runs
the whole engagement with no human check-ins: passive recon, stack fingerprinting,
WAF/CDN detection, endpoint enumeration, evidence-backed vulnerability probing,
an **iterative plan → attack → observe → pivot → re-attack loop**, an optional LLM
reasoning layer, and professional reporting (JSON + Markdown + self-contained HTML)
plus a full request/response audit trail.

**Every finding ships a reproducible proof of concept (a ready-to-run `curl`
command), not just an assertion.** A finding is "confirmed" only when the response
demonstrates the flaw — or, for blind/SSRF classes, when an out-of-band canary
proves it — otherwise it is labeled "suspected".

## Install (any OS — Linux, macOS, Windows)

Runs anywhere Python 3.10+ runs. Dependencies are minimal: `requests`,
`beautifulsoup4`, `PyYAML` — everything else is stdlib (plus Playwright as an
optional extra for the browser-based modules).

```bash
cd zeroday

# editable install into a project venv (recommended)
uv venv && uv pip install -e .

# or a plain pip install into your active environment
pip install -e .

# or run straight from a checkout, no install at all
uv run zeroday --version
```

Cross-platform notes: on Windows the venv interpreter is
`.venv\Scripts\python.exe` (`.venv/bin/python` on macOS/Linux), but `uv run` and
the `zeroday` console script behave identically on all three OSes. The
external toolchain (`nmap`/`nuclei`/`ffuf`/`whatweb`) is auto-detected on your
`PATH` and skipped when absent, so the native scanners run everywhere even with
no extra tools installed.

## Run

```bash
zeroday https://target.example.com
# or
uv run zeroday http://127.0.0.1:5001 --depth 1 --out ./reports
```

Options: `--depth` (crawl depth), `--rate` (seconds/request), `--timeout`,
`--verify-tls`, `--out` (report dir), `--scope FILE`, `--wordlist FILE`,
`--waves N` (iterative attack waves, default 2), `--no-toolchain`, `--llm` /
`--no-llm`, `--model`, `--base-url`.

## Run it as an agent (interactive / ReAct), not a harness

The one-shot `zeroday <target>` is a fixed pipeline. For a **live agent**
that plans, acts, observes, and adapts — and that you can steer — use the
interactive shell:

```bash
zeroday --interactive http://127.0.0.1:5001
# or
zeroday shell http://127.0.0.1:5001          # alias
# start with an objective already loaded
zeroday --interactive --goal "find and prove every injection and auth bug" http://127.0.0.1:5001
```

Inside the shell you can drive the agent by hand (`/recon`, `/enumerate`,
`/modules`, `/attack sqli jwt`, `/findings`, `/report`) or hand it a goal
(`/goal "…"`) and let it run its **think → act → observe** loop. With an LLM
configured (see below) the model chooses each next tool call from what it has
observed; without one it falls back to the deterministic autopilot.

The agent's tools (also usable headless via the loop) are: `recon`,
`subdomain_enum`, `port_scan`, `collect_urls`, `dork`, `enumerate`,
`list_modules`, `attack`, `pivot`, `send_request` (arbitrary method/headers/
body), `create_tool` (write + run a Python script on the fly), `run_command`
(arbitrary shell), `get_findings`, and `report`.

### LLM refusal resilience

The agent keeps working even when the LLM is uncooperative. Pentest work is
sometimes met with a safety refusal or a stall; rather than silently stopping,
the loop **detects** the refusal, **re-frames** the request with the authorised
scope, and — if the model still refuses — **falls back to deterministic
execution** so the authorised scan completes anyway. A transport/API failure
mid-loop triggers the same fallback. The result report records whether a
fallback occurred (`fell_back`, `refusals`).

## Recon & OSINT (real recon, not just one host)

The attack surface is a whole domain and its infrastructure, not a single URL.
zeroday's recon layer reaches it with or without extra tooling:

| Capability | Sources (native, zero install) | External tools (auto-detected, skipped if absent) |
|---|---|---|
| Subdomain enum | `crt.sh` cert-transparency, Wayback CDX | `subfinder`, `sublist3r`, `assetfinder`, `amass` |
| Historical URLs | Wayback CDX | `gau`, `waybackurls`, `httpx` |
| Port scan | native TCP connect scan | `naabu`, `masscan`, `nmap` |
| GitHub dorking | — | `gh search code` (authenticated) |
| Google dorking | — | `googler` / `ddgr` (or ready-to-open URLs) |

The **native** paths mean subdomain discovery, historical-URL gathering, and
port scanning work out of the box on Linux/macOS/Windows with only `requests`.
Install the optional Go tools for faster/deeper coverage:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
pip install sublist3r          # sublist3r is Python
```

GitHub dorking needs `gh` (https://cli.github.com) logged in — the agent then
runs `gh search code` for leaked keys, `.env` files, private keys, DB URLs, and
the org's repo footprint.

## Self-improving skills (auto + user-provided)

zeroday learns. Skills are plain Markdown files with YAML frontmatter, stored
under `~/.zeroday/skills/` (plus `zeroday/skills/` for bundled seeds). Two ways
they come into existence:

* **User-provided** — drop a `.md` skill into the directory, or point
  `--skills-dir` at your own folder. They load automatically.
* **Auto-created** — after an engagement, the agent reviews its top confirmed
  finding and writes a reusable skill for that technique (LLM-drafted when a
  key is configured, else a deterministic template). Auto-skills are marked
  `created_by: agent`.

```bash
zeroday --list-skills                       # see what's in the library
zeroday --skill jwt-attacks <target>        # force-load a skill by name
zeroday --no-auto-skill <target>            # disable auto-creation
zeroday --skills-dir ./my-skills <target>   # add your own skills dir
```

Before an engagement the agent scores every skill against the goal + target and
injects the top matches into its context, so accumulated experience is *used*,
not just stored. A lightweight curator tracks usage and flags stale skills
(never deletes).

## Durable knowledge store (cross-run memory)

Every engagement records its **assets** (hosts, subdomains, endpoints), its
**findings** (with technique + evidence + PoC), and its **techniques** into a
local SQLite store at `~/.zeroday/knowledge.db`. A later run against the same
domain can `recall` prior findings instead of starting cold — zeroday's answer
to ARTEX's dual-graph architecture, self-contained (stdlib, no Postgres).

## Reproduce-before-report

With `--verify-findings`, zeroday re-issues each *confirmed* finding before
writing the report and downgrades any that no longer demonstrate their effect
to `suspected` (tagged `failed-recheck`). A finding is only worth reporting if
it reproduces a second time.

## The agent loop (fully autonomous, iterative)

1. **Recon** — response headers, tech fingerprint, TLS cert (subject/issuer/SANs),
   `robots.txt` / `sitemap.xml` / `security.txt`, plus an **OSINT sweep**
   (subdomains via crt.sh/Wayback/subfinder, historical URLs via gau/waybackurls,
   open ports via naabu/masscan/nmap/native) when the target is a real domain.
2. **WAF/CDN** — Cloudflare, AWS, Akamai, Imperva, Sucuri, F5, and proxy detection.
3. **Toolchain** — auto-detects and runs `nmap`, `nuclei`, `ffuf`, `whatweb` when
   installed (gracefully skipped otherwise; the native scanners always run).
4. **Enumeration** — common/sensitive paths, link crawling, input-surface
   extraction, directory-listing detection.
5. **Reason → Decide** — a target model and falsifiable hypotheses, scored into an
   ordered attack plan. **Every registered attack module runs** (hypothesis-triggered
   ones first, then a coverage sweep so nothing is silently skipped).
6. **Attack (wave 1)** — evidence-capturing probes across OWASP Top 10 + logic bugs,
   smuggling, race conditions, blind SQLi, GraphQL, prototype pollution, and SSRF
   (proven out-of-band via a callback canary).
7. **Pivot → re-attack (waves 2..N)** — findings from wave 1 are turned into
   *targeted* follow-ups (specific endpoint + parameter) and re-attacked, until a
   wave adds no new findings or `--waves` is exhausted.
8. **Report** — JSON + Markdown + HTML, every finding with a reproducible PoC, plus
   a `.transcript.jsonl` audit trail of every request/response.

## LLM reasoning layer (optional, fail-closed)

The agent runs fully without an LLM. To enable the "smart" layer, point it at any
OpenAI-compatible endpoint via environment variables:

```bash
export PENTEST_LLM_API_KEY="..."          # or OPENAI_API_KEY
export PENTEST_LLM_BASE_URL="https://api.deepseek.com/v1"   # or OPENAI_BASE_URL
export PENTEST_LLM_MODEL="deepseek-chat"  # default: gpt-4o-mini
```

Works with OpenAI, DeepSeek, OpenRouter, Ollama, LM Studio, etc. No key set →
deterministic mode, still a complete report.

When the LLM is enabled it also drives the **pivot step**: after wave 1 it reads
the actual findings and proposes targeted follow-up checks (specific endpoint +
parameter), so the loop adapts to what it found instead of re-running the same
checklist.

### Out-of-band SSRF proof

SSRF is proven, not guessed: the agent injects a unique callback URL into every
URL-accepting parameter and confirms the flaw only when the callback receives
that token. Against a localhost target it spins up a loopback listener; for
remote targets set a public collaborator URL:

```bash
export PENTEST_CALLBACK_URL="https://your-collaborator.example"  # unique token is appended
```

## Demo (proof-of-concept target)

```bash
# terminal 1 — intentionally-vulnerable app on :5001
python demo/app.py

# terminal 2 — scan it (one-shot) or drive it as an agent
uv run zeroday http://127.0.0.1:5001 --depth 1 --out ./reports
uv run zeroday --interactive http://127.0.0.1:5001
```

The demo is deliberately vulnerable (reflected XSS, error-based + blind SQLi, SSRF,
open redirect, path traversal, SSTI, command injection, XXE, IDOR, unauthenticated
admin, default credentials, JWT alg=none, traceback disclosure, and more) so a
single run demonstrates the full kill chain. **Never deploy it.**

## Safety model

- Benign detection payloads only — no exploitation, no exfiltration, no destructive actions.
- Redirects are followed manually and never leave the target origin.
- Rate-limited by default; configurable.
- Scope ledger (`--scope`) is recorded in the report; the audit trail makes every
  request attributable.

## Tests

```bash
uv run pytest tests/ -q
```
