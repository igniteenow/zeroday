"""Interactive agent shell: run zeroday as a *live agent*, not a one-shot harness.

The one-shot CLI (``zeroday <target>``) runs a fixed pipeline and exits.
This module adds the other half of being an agent:

* **A tool registry** — the recon/enumerate/attack/pivot/report phases, the
  full attack-module catalogue, and an arbitrary shell (``run_command``) are
  exposed as named tools with OpenAI function-calling schemas.
* **A ReAct loop** — when an LLM key is configured, the model decides each
  next tool call from what it has observed (think -> act -> observe -> repeat),
  instead of following a hard-coded checklist. Fail-closed: with no LLM the
  loop falls back to the deterministic autopilot (the full pipeline).
* **An interactive REPL** — ``zeroday --interactive <target>`` drops you
  into a persistent session where you can steer the agent (``/goal``,
  ``/attack``, ``/findings``, ``/report``) and it keeps state across turns.

Every tool call is attributable and every finding keeps its evidence; the
safety model is unchanged (authorized targets only, detection payloads only).
"""

from __future__ import annotations

import json
import os
import subprocess

from .agent import PentestAgent
from .attack import OWASP_TOP10, get_module, module_names
from .llm import LLM

# How many model round-trips the ReAct loop may take before it must stop.
DEFAULT_MAX_ITERATIONS = 30

SYSTEM_PROMPT = (
    "You are zeroday, an autonomous penetration-testing agent driving a target "
    "web application. You operate ONLY against targets you are authorized to "
    "test, and you use detection payloads only — no exploitation, no "
    "exfiltration, no destructive actions.\n\n"
    "You work in a loop: think, choose a tool, observe the result, then decide "
    "the next step. You have these tools: {tool_names}.\n\n"
    "Evidence discipline is non-negotiable. A finding is 'confirmed' only when "
    "the response DEMONSTRATES the flaw (an error string, an evaluated marker, "
    "an out-of-band callback, or a measurable delay). A payload merely reflected "
    "back verbatim is NOT confirmation — call it suspected or drop it.\n\n"
    "Typical flow: recon -> enumerate -> list_modules -> attack (the reasoned "
    "plan, or a targeted subset) -> pivot -> report. Use run_command to reach "
    "for external tooling (nmap, nuclei, ffuf, curl, whatweb). When you have "
    "covered the target, write the report and give a concise summary of what "
    "you found and the evidence for each confirmed finding."
)


# --------------------------------------------------------------------------- #
# Tool schemas (OpenAI function-calling format)
# --------------------------------------------------------------------------- #

def _schema(name: str, description: str, properties: dict, required: list[str] | None = None) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required or [],
            },
        },
    }


def build_tool_schemas() -> list[dict]:
    return [
        _schema(
            "recon",
            "Passive recon + fingerprinting: response headers, tech stack, TLS "
            "certificate, robots/sitemap/security.txt, WAF/CDN detection, and the "
            "optional external toolchain (nmap/nuclei/ffuf/whatweb). Populates the "
            "target model. Run this first.",
            {},
        ),
        _schema(
            "enumerate",
            "Crawl the target and extract the attack surface: same-origin links, "
            "common/sensitive paths, and every form/query input (method, path, "
            "parameter names). Also attempts best-effort self-registration + login "
            "so authenticated modules have a session.",
            {"depth": {"type": "integer", "description": "Crawl depth (default 1)."}},
        ),
        _schema(
            "list_modules",
            "List the available attack modules (name, description, OWASP category) "
            "so you can pick a targeted subset. Use this before a targeted attack.",
            {},
        ),
        _schema(
            "attack",
            "Run attack modules. Pass `modules` (a list of module names) for a "
            "targeted strike, optionally constrained to specific `endpoints` and "
            "`params`. If `modules` is empty, runs the full reasoned attack plan.",
            {
                "modules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Module names to run (see list_modules). Empty = run the reasoned plan.",
                },
                "endpoints": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional: restrict to these endpoint paths.",
                },
                "params": {
                    "type": "object",
                    "description": "Optional: map of path -> list of parameter names to test.",
                },
            },
            ["modules"],
        ),
        _schema(
            "pivot",
            "Turn the findings found so far into targeted follow-up checks "
            "(specific endpoint + parameter) and re-attack them. Use after a "
            "first attack wave to deepen coverage.",
            {},
        ),
        _schema(
            "run_command",
            "Run an arbitrary shell command for external tooling (nmap, nuclei, "
            "ffuf, curl, whatweb, python, ...). Output is captured and returned. "
            "Use only against the authorized target; keep commands non-destructive.",
            {
                "command": {
                    "type": "string",
                    "description": "The shell command to run (one line).",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Seconds before the command is killed (default 120).",
                },
            },
            ["command"],
        ),
        _schema(
            "get_findings",
            "List the findings collected so far (severity, title, endpoint, "
            "confidence). Filter by `severity` to focus on high/critical.",
            {
                "severity": {
                    "type": "string",
                    "description": "Optional severity filter: critical|high|medium|low|info.",
                },
            },
        ),
        _schema(
            "report",
            "Write the engagement reports (JSON + Markdown + HTML + request/"
            "response transcript) and return their paths. Call this when you are "
            "done attacking.",
            {},
        ),
    ]


# --------------------------------------------------------------------------- #
# Tool executor — binds tool names to the live PentestAgent state
# --------------------------------------------------------------------------- #

class ToolExecutor:
    """Dispatches tool calls to a ``PentestAgent``, tracking what has run."""

    def __init__(self, agent: PentestAgent, command_timeout: int = 120) -> None:
        self.agent = agent
        self.command_timeout = command_timeout
        self._recon_done = False
        self._enum_done = False
        self.command_history: list[dict] = []

    # ------------------------------------------------------------- dispatch

    def call(self, name: str, args: dict) -> str:
        """Execute one tool call and return a JSON string result for the model."""
        try:
            handler = getattr(self, f"_tool_{name}")
        except AttributeError:
            return json.dumps({"error": f"unknown tool: {name}"})
        try:
            result = handler(args or {})
        except Exception as e:  # a failing tool must not kill the loop
            return json.dumps({"error": f"{name} raised {type(e).__name__}: {e}"})
        if isinstance(result, str):
            return result
        return json.dumps(result, default=str)

    # ----------------------------------------------------------------- tools

    def _tool_recon(self, args: dict) -> dict:
        if self._recon_done:
            return {"note": "recon already run", "tech": self.agent.info.get("tech"),
                    "waf": self.agent.info.get("waf")}
        self.agent.recon_phase()
        self._recon_done = True
        return {
            "tech": self.agent.info.get("tech"),
            "waf": self.agent.info.get("waf"),
            "tls": self.agent.info.get("tls"),
            "toolchain": {k: (v if isinstance(v, (int, str, bool, list)) else str(v)[:400])
                          for k, v in (self.agent.info.get("toolchain") or {}).items()},
            "findings_so_far": len(self.agent.findings),
        }

    def _tool_enumerate(self, args: dict) -> dict:
        depth = int(args.get("depth") or self.agent.max_depth)
        if self._enum_done:
            return {"note": "already enumerated", "endpoints": len(self.agent.info.get("endpoints", [])),
                    "surface": len(self.agent.info.get("surface", []))}
        self.agent.max_depth = depth
        self.agent.enumerate_phase()
        self._enum_done = True
        return {
            "endpoints": self.agent.info.get("endpoints", []),
            "surface": self.agent.info.get("surface", []),
            "authenticated": bool(self.agent.session and self.agent.session.authenticated),
            "findings_so_far": len(self.agent.findings),
        }

    def _tool_list_modules(self, args: dict) -> dict:
        mods = []
        for name in sorted(module_names()):
            m = get_module(name)
            mods.append({
                "name": name,
                "description": m.description if m else "",
                "owasp": m.owasp if m else [],
                "severity": m.default_severity if m else "",
            })
        return {"modules": mods, "owasp_top10": OWASP_TOP10}

    def _tool_attack(self, args: dict) -> dict:
        modules = list(args.get("modules") or [])
        endpoints = list(args.get("endpoints") or [])
        params = args.get("params") or {}

        # If no modules specified, run the reasoned plan (reason -> decide -> attack).
        if not modules:
            plan = self.agent.plan_phase()
            self.agent.attack_phase(plan)
            return {
                "plan": [s.module for s in plan],
                "findings_so_far": len(self.agent.findings),
                "new_high_critical": sum(
                    1 for f in self.agent.findings if f.severity in ("critical", "high")
                ),
            }

        # Validate/keep only known module names; report unknown ones.
        known = set(module_names())
        valid = [m for m in modules if m in known]
        unknown = [m for m in modules if m not in known]

        surface: list[dict] | None = None
        if endpoints or params:
            surface = []
            eps = endpoints or list(params.keys())
            for ep in eps:
                path = ep if ep.startswith("/") else "/" + ep
                surface.append({"method": "GET", "path": path, "params": params.get(path, [])})

        new_findings = self.agent.run_modules(
            valid, surface=surface, endpoints=endpoints or None, label="agent"
        )
        return {
            "ran": valid,
            "unknown_modules": unknown,
            "new_findings": [
                {"title": f.title, "severity": f.severity, "endpoint": f.endpoint,
                 "confidence": f.confidence}
                for f in new_findings
            ],
            "findings_so_far": len(self.agent.findings),
        }

    def _tool_pivot(self, args: dict) -> dict:
        before = len(self.agent.findings)
        self.agent.pivot_phase()
        return {"new_findings": len(self.agent.findings) - before,
                "findings_so_far": len(self.agent.findings)}

    def _tool_run_command(self, args: dict) -> dict:
        command = str(args.get("command") or "").strip()
        if not command:
            return {"error": "empty command"}
        timeout = int(args.get("timeout") or self.command_timeout)
        # Record the command for attribution/audit.
        self.command_history.append({"command": command, "timeout": timeout})
        self.agent.info.setdefault("commands", []).append(command)
        cwd = self.agent.out_dir if os.path.isdir(self.agent.out_dir) else None
        try:
            p = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
            )
            return {
                "exit": p.returncode,
                "stdout": (p.stdout or "")[-8000:],
                "stderr": (p.stderr or "")[-2000:],
            }
        except subprocess.TimeoutExpired:
            return {"exit": -1, "error": f"timed out after {timeout}s"}
        except Exception as e:
            return {"exit": -1, "error": f"{type(e).__name__}: {e}"}

    def _tool_get_findings(self, args: dict) -> dict:
        sev = args.get("severity")
        out = []
        seen: set[tuple[str, str]] = set()
        for f in self.agent.findings:
            if sev and f.severity != sev:
                continue
            key = (f.title, f.endpoint)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "severity": f.severity, "title": f.title, "endpoint": f.endpoint,
                "confidence": f.confidence, "category": f.category,
            })
        return {"count": len(out), "findings": out}

    def _tool_report(self, args: dict) -> dict:
        result = self.agent.finalize()
        return {"paths": result.get("paths", {}), "total_findings": len(result.get("findings", []))}


# --------------------------------------------------------------------------- #
# ReAct loop — LLM-driven tool-calling, deterministic fallback
# --------------------------------------------------------------------------- #

class AgentLoop:
    """The think -> act -> observe loop. LLM-driven when available, else autopilot."""

    def __init__(self, agent: PentestAgent, llm: LLM | None = None,
                 max_iterations: int = DEFAULT_MAX_ITERATIONS) -> None:
        self.agent = agent
        self.llm = llm
        self.max_iterations = max_iterations
        self.executor = ToolExecutor(agent)

    # ------------------------------------------------------------------- run

    def run_goal(self, goal: str, max_iterations: int | None = None) -> dict:
        """Pursue a goal and return a result dict.

        With an LLM configured, drives a bounded ReAct loop. Without one, runs
        the deterministic full pipeline (autopilot) so the result is still a
        complete engagement report.
        """
        if not (self.llm and self.llm.enabled):
            return self._autopilot(goal)

        schemas = build_tool_schemas()
        tool_names = ", ".join(s["function"]["name"] for s in schemas)
        system = SYSTEM_PROMPT.format(tool_names=tool_names)
        messages: list[dict] = [
            {"role": "system", "content": system},
            {"role": "user", "content": goal},
        ]
        budget = max_iterations or self.max_iterations
        steps = 0
        trace: list[str] = []
        final_text = ""

        while steps < budget:
            resp = self.llm.chat(messages, tools=schemas, temperature=0.3, max_tokens=2000)
            if resp is None:
                final_text = "(LLM unavailable mid-loop — stopping; reports still written.)"
                break
            msg = resp["choices"][0]["message"]
            tool_calls = msg.get("tool_calls") or []

            if not tool_calls:
                final_text = msg.get("content") or ""
                break

            # Append the assistant turn (with its tool calls) and execute each.
            messages.append({
                "role": "assistant",
                "content": msg.get("content") or "",
                "tool_calls": tool_calls,
            })
            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name", "")
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                trace.append(name)
                result = self.executor.call(name, args)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id") or f"call_{steps}_{name}",
                    "content": result,
                })
            steps += 1

        # Always persist reports so the engagement is durable.
        paths = {}
        try:
            paths = (self.agent.finalize() or {}).get("paths", {})
        except Exception:
            paths = {}

        return {
            "final": final_text or "(no final summary produced)",
            "iterations": steps,
            "tool_trace": trace,
            "findings": self.agent.findings,
            "info": self.agent.info,
            "paths": paths,
        }

    def _autopilot(self, goal: str) -> dict:
        result = self.agent.run()
        return {
            "final": (
                f"Deterministic autopilot completed (no LLM configured). "
                f"{len(result['findings'])} finding(s) across the full pipeline."
            ),
            "iterations": 0,
            "tool_trace": ["autopilot"],
            "findings": result["findings"],
            "info": result["info"],
            "paths": result["paths"],
        }


# --------------------------------------------------------------------------- #
# REPL — the interactive session
# --------------------------------------------------------------------------- #

HELP = """\
zeroday pentest agent — interactive session.

  /goal <text>      set an objective and let the agent pursue it (ReAct loop)
  /run              run the deterministic full pipeline now (autopilot)
  /tools            list the agent's tools
  /modules          list the attack modules (name — description)
  /attack <a> [b]   run specific attack module(s) now (names from /modules)
  /recon            run recon + WAF + toolchain
  /enumerate        crawl + input-surface + self-register/login
  /findings         show findings so far (severity, title, endpoint)
  /report           write JSON/MD/HTML reports + transcript
  /help             show this help
  /exit | /quit     leave the session
"""


class AgentShell:
    """A persistent, steerable agent session (REPL)."""

    def __init__(self, agent: PentestAgent, llm: LLM | None = None) -> None:
        self.agent = agent
        self.llm = llm
        self.loop = AgentLoop(agent, llm)
        self.executor = self.loop.executor

    # ------------------------------------------------------------------ repl

    def repl(self, initial_goal: str | None = None) -> int:
        self._banner()
        if initial_goal:
            self._run_goal(initial_goal)
        while True:
            try:
                line = input("robo> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not line:
                continue
            if line.startswith("/"):
                cmd, _, rest = line.partition(" ")
                cmd = cmd.lower()
                rest = rest.strip()
                if cmd in ("/exit", "/quit"):
                    return 0
                if cmd == "/help":
                    print(HELP)
                elif cmd == "/tools":
                    for s in build_tool_schemas():
                        print(f"  {s['function']['name']:<14} {s['function']['description']}")
                elif cmd == "/modules":
                    for name in sorted(module_names()):
                        m = get_module(name)
                        desc = (m.description if m else "")
                        print(f"  {name:<22} {desc}")
                elif cmd == "/recon":
                    print(self.executor._tool_recon({}))
                elif cmd == "/enumerate":
                    print(self.executor._tool_enumerate({}))
                elif cmd == "/findings":
                    self._print_findings()
                elif cmd == "/report":
                    print(json.dumps(self.executor._tool_report({}), indent=2, default=str))
                elif cmd == "/run":
                    self._run_pipeline()
                elif cmd == "/attack":
                    names = [n for n in rest.split() if n]
                    if not names:
                        print("usage: /attack <module> [<module> ...]  (names from /modules)")
                    else:
                        print(json.dumps(self.executor._tool_attack({"modules": names}), indent=2, default=str))
                elif cmd == "/goal":
                    if not rest:
                        print("usage: /goal <objective>")
                    else:
                        self._run_goal(rest)
                else:
                    print(f"unknown command {cmd!r} — /help for commands")
            else:
                # A bare line is treated as a goal/instruction to the agent.
                self._run_goal(line)

    # ---------------------------------------------------------------- helpers

    def _banner(self) -> None:
        llm = "LLM agent (ReAct)" if (self.llm and self.llm.enabled) else "deterministic autopilot (no LLM)"
        print(f"zeroday pentest agent — {llm}")
        print(f"Target: {self.agent.target}   Authorized targets only.")
        print("Type /help for commands, or give the agent a goal.")

    def _run_goal(self, goal: str) -> None:
        print(f"\n[goal] {goal}")
        result = self.loop.run_goal(goal)
        if result["tool_trace"]:
            print(f"[trace] " + " -> ".join(result["tool_trace"]))
        print(f"[done] {result['final']}")
        self._print_findings()
        for kind, path in (result.get("paths") or {}).items():
            print(f"  {kind}: {path}")

    def _run_pipeline(self) -> None:
        print("\n[autopilot] running the full deterministic pipeline...")
        result = self.agent.run()
        self._print_findings()
        for kind, path in result["paths"].items():
            print(f"  {kind}: {path}")

    def _print_findings(self) -> None:
        seen: set[tuple[str, str]] = set()
        shown = 0
        for f in sorted(self.agent.findings, key=lambda x: x.severity):
            key = (f.title, f.endpoint)
            if key in seen:
                continue
            seen.add(key)
            shown += 1
            print(f"  [{f.severity.upper():8}] {f.title}  ({f.confidence})  {f.endpoint}")
        print(f"  — {shown} finding(s) total")


# --------------------------------------------------------------------------- #
# Convenience factory
# --------------------------------------------------------------------------- #

def make_shell(target: str, llm: LLM | None = None, **kwargs) -> AgentShell:
    """Build a ``PentestAgent`` + ``AgentShell`` for an interactive session.

    ``kwargs`` are the same options ``PentestAgent`` accepts (rate_limit,
    timeout, max_depth, out_dir, etc.).
    """
    agent = PentestAgent(target, llm=llm, **kwargs)
    return AgentShell(agent, llm)
