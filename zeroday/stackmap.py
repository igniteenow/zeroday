"""Stack-aware hunt map — the fingerprint tells you where the bodies are.

A senior pentester never hunts blind: the stack dictates the threat model.
Java means deserialization and template engines; PHP means includes and type
juggling; IIS means Windows internals and ViewState; Node means prototype
pollution; Python means SSTI and pickle. This module is that instinct as
data: fingerprint in, ordered hunting priorities + technique notes out.

Consumed by the decision engine (hypothesis generation) and surfaced in the
report's target model so the reasoning layer sees *why* a class is hot.
"""

from __future__ import annotations

# fingerprint needle (lowercased substring of any tech label) ->
# (stack key, human label)
_STACK_NEEDLES = {
    "java": ("java", "Java/JVM"),
    "jsessionid": ("java", "Java/JVM"),
    "tomcat": ("java", "Java (Tomcat)"),
    "spring": ("java", "Java (Spring)"),
    "jetty": ("java", "Java (Jetty)"),
    "php": ("php", "PHP"),
    "laravel": ("php", "PHP (Laravel)"),
    "wordpress": ("php", "PHP (WordPress)"),
    "asp.net": ("dotnet", "ASP.NET"),
    ".net": ("dotnet", ".NET"),
    "iis": ("dotnet", "IIS/Windows"),
    "node": ("node", "Node.js"),
    "express": ("node", "Node.js (Express)"),
    "connect.sid": ("node", "Node.js (Express)"),
    "django": ("python", "Python (Django)"),
    "flask": ("python", "Python (Flask)"),
    "jinja": ("python", "Python (Jinja2)"),
    "python": ("python", "Python"),
    "rails": ("ruby", "Ruby on Rails"),
    "ruby": ("ruby", "Ruby"),
}

# stack key -> [(module name, why it's hot on this stack), ...]
# Module names must exist in the attack registry; unknown names are skipped
# by the engine (get_module returns None and the hypothesis is dropped).
_STACK_MODULES: dict[str, list[tuple[str, str]]] = {
    "java": [
        ("deserialization", "Java stack: serialized objects (rO0AB) are the classic RCE primitive."),
        ("ssti", "Java template engines (Freemarker/Thymeleaf/Velocity) evaluate injected expressions."),
        ("xxe", "Java XML parsers historically expand external entities."),
        ("path_traversal", "Java file-serving code often normalizes paths late."),
    ],
    "php": [
        ("path_traversal", "PHP file inclusion (LFI/RFI) and wrapper abuse are stack-defining."),
        ("xxe", "PHP libxml expands entities unless explicitly disabled."),
        ("sqli", "PHP's stringly-typed query building is injection-prone."),
        ("deserialization", "PHP unserialize() on cookies/params is an object-injection primitive."),
        ("file_upload_rce", "PHP upload handlers frequently trust extensions/MIME."),
    ],
    "dotnet": [
        ("deserialization", "ASP.NET ViewState/BinaryFormatter deserialization — RCE when unsigned."),
        ("xxe", ".NET XmlDocument expands entities in older defaults."),
        ("path_traversal", "Windows path quirks (..\\, alternate streams) fold naive filters."),
        ("ssti", "Razor/engine string interpolation can evaluate injected templates."),
    ],
    "node": [
        ("prototype_pollution", "Node/JS object merging makes prototype pollution the stack bug."),
        ("ssti", "Pug/EJS/Handlebars server-side rendering evaluates injected templates."),
        ("nosql_injection", "Express + Mongo stacks pass JSON operators straight to queries."),
        ("ssrf", "Node services commonly fetch user-supplied URLs (webhooks, avatars)."),
    ],
    "python": [
        ("ssti", "Jinja2/Django templates evaluate {{ }} expressions — math-eval probes apply."),
        ("deserialization", "pickle/yyaml load on untrusted data is a direct RCE primitive."),
        ("sqli", "Format-string query building appears constantly in Python codebases."),
        ("command_injection", "os.system/subprocess shell=True patterns are common in Python."),
    ],
    "ruby": [
        ("deserialization", "Ruby Marshal/YAML load on cookies is the classic Rails RCE."),
        ("sqli", "ActiveRecord raw fragments are injection-prone."),
        ("ssti", "ERB templates evaluate injected Ruby."),
    ],
}

# OS-level guidance (from recon's os_hint) -> extra technique notes.
_OS_NOTES = {
    "windows": [
        "Windows server: try IIS short-name (~) enumeration, Windows path "
        "traversal (..\\..\\windows\\win.ini), and .NET ViewState/deserialization.",
        "Windows command contexts: cmd/powershell syntax in command-injection "
        "probes; '&' separators; certutil/powershell download cradles.",
    ],
    "linux": [
        "Linux server: /etc/passwd and /proc/self/environ traversal reads, "
        "bash/sh command separators, cron and /tmp writables.",
    ],
}


def detect_stacks(tech: list[str]) -> list[str]:
    """Map fingerprint labels to stack keys, ordered by first sighting."""
    seen: list[str] = []
    joined = [t.lower() for t in tech]
    for label in joined:
        for needle, (key, _human) in _STACK_NEEDLES.items():
            if needle in label and key not in seen:
                seen.append(key)
    return seen


def stack_hypotheses(tech: list[str]) -> list[tuple[str, str]]:
    """[(module, why)] hunting priorities implied by the fingerprint."""
    out: list[tuple[str, str]] = []
    for stack in detect_stacks(tech):
        out.extend(_STACK_MODULES.get(stack, []))
    # De-dupe by module, keeping the first (highest-priority) rationale.
    seen: set[str] = set()
    uniq: list[tuple[str, str]] = []
    for mod, why in out:
        if mod not in seen:
            seen.add(mod)
            uniq.append((mod, why))
    return uniq


def stack_notes(tech: list[str], os_name: str | None = None) -> list[str]:
    """Human/LLM-facing technique guidance for the fingerprint + OS."""
    notes: list[str] = []
    for stack in detect_stacks(tech):
        human = next((h for n, (k, h) in _STACK_NEEDLES.items()
                      if k == stack and any(n in t.lower() for t in tech)), stack)
        notes.append(f"{human}: hunt " + "; ".join(
            m for m, _w in _STACK_MODULES.get(stack, [])))
    if os_name:
        key = "windows" if "windows" in os_name.lower() else (
            "linux" if any(k in os_name.lower() for k in ("linux", "unix", "freebsd")) else None)
        if key:
            notes.extend(_OS_NOTES[key])
    return notes
