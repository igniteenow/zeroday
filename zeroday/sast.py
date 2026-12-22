"""Source-code security audit (SAST) engine for the zeroday pentest agent.

Static, regex-driven audit of a source tree. Complements the DAST half of
zeroday: findings here are converted into live black-box test hints via
:func:`to_hypotheses` so the agent can attempt real exploitation of
statically-suspected weaknesses.

Public API:
    audit_source(path, max_file_bytes=400_000) -> list[dict]
    run_semgrep(path, timeout=300) -> list[dict]
    to_hypotheses(findings) -> list[dict]
    summarize(findings) -> dict
    SECRETS_RULES / SINK_RULES  (introspectable compiled rule tables)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any

__all__ = [
    "SECRETS_RULES",
    "SINK_RULES",
    "RULES",
    "audit_source",
    "run_semgrep",
    "to_hypotheses",
    "summarize",
]

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "__pycache__",
    ".next",
    "target",
    ".idea",
    ".vscode",
    "vendor",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}

EXT_LANGUAGE = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".php": "php",
    ".phtml": "php",
    ".java": "java",
}

_SEVERITIES = ("critical", "high", "medium", "low", "info")

# ---------------------------------------------------------------------------
# Rule table.
#
# Each rule is a dict:
#   id:         stable rule identifier (tests assert on these)
#   pattern:    regex string, matched per line (compiled with IGNORECASE
#               when `ignorecase` is set)
#   languages:  list of language names, or None for cross-language
#   severity:   critical|high|medium|low|info
#   title:      human title
#   cwe:        CWE id string
#   message:    remediation-oriented description
#   confidence: 0-100
#   kind:       "secret" | "sink"
#   exclude:    optional regex; if it matches the same line, skip
#   hypothesis: optional list of live-test hint dicts
# ---------------------------------------------------------------------------

RULES: list[dict[str, Any]] = [
    # ------------------------------------------------------------------
    # Secrets
    # ------------------------------------------------------------------
    {
        "id": "secret_aws_access_key",
        "pattern": r"\bAKIA[0-9A-Z]{16}\b",
        "languages": None,
        "severity": "critical",
        "title": "AWS access key ID",
        "cwe": "CWE-798",
        "message": "Hardcoded AWS access key ID committed to source.",
        "confidence": 95,
        "kind": "secret",
    },
    {
        "id": "secret_private_key",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
        "languages": None,
        "severity": "critical",
        "title": "Private key material",
        "cwe": "CWE-321",
        "message": "Private key block embedded in source.",
        "confidence": 98,
        "kind": "secret",
    },
    {
        "id": "secret_jwt_secret",
        "pattern": r"(?i)jwt[_-]?(secret|key)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        "languages": None,
        "severity": "high",
        "title": "Hardcoded JWT secret",
        "cwe": "CWE-798",
        "message": "JWT signing secret hardcoded; tokens are forgeable.",
        "confidence": 88,
        "kind": "secret",
    },
    {
        "id": "secret_generic_assignment",
        "pattern": r"(?i)\b(api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]",
        "languages": None,
        "severity": "high",
        "title": "Hardcoded credential assignment",
        "cwe": "CWE-798",
        "message": "Credential-like variable assigned a string literal.",
        "confidence": 70,
        "kind": "secret",
        "exclude": r"(?i)(example|sample|dummy|placeholder|changeme|your[_-])",
    },
    {
        "id": "secret_db_url_creds",
        "pattern": r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:/\s'\"]+:[^@\s'\"]+@",
        "languages": None,
        "severity": "critical",
        "title": "Database URL with embedded credentials",
        "cwe": "CWE-798",
        "message": "Connection string embeds username/password.",
        "confidence": 92,
        "kind": "secret",
    },
    {
        "id": "secret_slack_token",
        "pattern": r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
        "languages": None,
        "severity": "critical",
        "title": "Slack token",
        "cwe": "CWE-798",
        "message": "Slack API token committed to source.",
        "confidence": 95,
        "kind": "secret",
    },
    {
        "id": "secret_github_token",
        "pattern": r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
        "languages": None,
        "severity": "critical",
        "title": "GitHub token",
        "cwe": "CWE-798",
        "message": "GitHub personal/OAuth token committed to source.",
        "confidence": 95,
        "kind": "secret",
    },
    {
        "id": "secret_openai_token",
        "pattern": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
        "languages": None,
        "severity": "critical",
        "title": "OpenAI-style API key",
        "cwe": "CWE-798",
        "message": "OpenAI-style API key committed to source.",
        "confidence": 90,
        "kind": "secret",
    },
    # ------------------------------------------------------------------
    # Python sinks
    # ------------------------------------------------------------------
    {
        "id": "py_eval",
        "pattern": r"\beval\s*\(",
        "languages": ["python"],
        "severity": "high",
        "title": "eval() usage",
        "cwe": "CWE-95",
        "message": "eval() on attacker-influenced input enables code/template injection.",
        "confidence": 70,
        "kind": "sink",
        "hypothesis": [
            {"attack": "ssti", "endpoint_guess": "/", "param_guess": "q"},
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "q"},
        ],
    },
    {
        "id": "py_exec",
        "pattern": r"\bexec\s*\(",
        "languages": ["python"],
        "severity": "high",
        "title": "exec() usage",
        "cwe": "CWE-95",
        "message": "exec() on attacker-influenced input enables code injection.",
        "confidence": 70,
        "kind": "sink",
    },
    {
        "id": "py_os_system",
        "pattern": r"\bos\.system\s*\(",
        "languages": ["python"],
        "severity": "high",
        "title": "os.system() shell call",
        "cwe": "CWE-78",
        "message": "os.system() with unsanitized input is OS command injection.",
        "confidence": 75,
        "kind": "sink",
        "hypothesis": [
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "cmd"},
        ],
    },
    {
        "id": "py_subprocess_shell",
        "pattern": r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*True",
        "languages": ["python"],
        "severity": "high",
        "title": "subprocess with shell=True",
        "cwe": "CWE-78",
        "message": "subprocess(..., shell=True) with unsanitized input is command injection.",
        "confidence": 80,
        "kind": "sink",
        "hypothesis": [
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "cmd"},
        ],
    },
    {
        "id": "py_pickle_loads",
        "pattern": r"\bpickle\.loads?\s*\(",
        "languages": ["python"],
        "severity": "high",
        "title": "pickle deserialization",
        "cwe": "CWE-502",
        "message": "pickle.loads on untrusted data is arbitrary code execution.",
        "confidence": 80,
        "kind": "sink",
    },
    {
        "id": "py_yaml_load_unsafe",
        "pattern": r"\byaml\.load\s*\(",
        "exclude": r"(?i)loader\s*=",
        "languages": ["python"],
        "severity": "high",
        "title": "yaml.load without SafeLoader",
        "cwe": "CWE-502",
        "message": "yaml.load() without SafeLoader allows object deserialization attacks.",
        "confidence": 80,
        "kind": "sink",
    },
    {
        "id": "py_marshal_loads",
        "pattern": r"\bmarshal\.loads?\s*\(",
        "languages": ["python"],
        "severity": "medium",
        "title": "marshal deserialization",
        "cwe": "CWE-502",
        "message": "marshal.loads on untrusted data is unsafe.",
        "confidence": 65,
        "kind": "sink",
    },
    {
        "id": "py_raw_input",
        "pattern": r"\braw_input\s*\(",
        "languages": ["python"],
        "severity": "medium",
        "title": "Python2 raw_input()",
        "cwe": "CWE-94",
        "message": "raw_input indicates Python2-era code; input() in py2 evals input.",
        "confidence": 60,
        "kind": "sink",
    },
    {
        "id": "py_debug_true",
        "pattern": r"\bdebug\s*=\s*True\b",
        "languages": ["python"],
        "severity": "medium",
        "title": "Debug mode enabled",
        "cwe": "CWE-489",
        "message": "Flask/Django debug mode exposes an interactive debugger (RCE via Werkzeug console).",
        "confidence": 75,
        "kind": "sink",
        "hypothesis": [
            {"attack": "admin_access", "endpoint_guess": "/console"},
        ],
    },
    {
        "id": "py_assert_authz",
        "pattern": r"\bassert\s+[^#\n]*\b(admin|is_authenticated|has_perm|permission|role|authorized)\b",
        "languages": ["python"],
        "severity": "medium",
        "title": "assert used for authorization",
        "cwe": "CWE-617",
        "message": "assert is stripped with -O; never use it for authz checks.",
        "confidence": 65,
        "kind": "sink",
    },
    {
        "id": "py_requests_no_verify",
        "pattern": r"\brequests\.[a-z]+\s*\([^)]*verify\s*=\s*False",
        "languages": ["python"],
        "severity": "medium",
        "title": "TLS verification disabled",
        "cwe": "CWE-295",
        "message": "requests with verify=False enables MITM.",
        "confidence": 85,
        "kind": "sink",
    },
    {
        "id": "py_sql_concat",
        "pattern": r"""(?i)\b(?:execute|executemany)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*%)""",
        "languages": ["python"],
        "severity": "high",
        "title": "SQL built via f-string/% formatting",
        "cwe": "CWE-89",
        "message": "SQL query constructed by string formatting is SQL injection.",
        "confidence": 78,
        "kind": "sink",
        "hypothesis": [
            {"attack": "sqli", "endpoint_guess": "/", "param_guess": "id"},
        ],
    },
    {
        "id": "py_open_user_path",
        "pattern": r"\bopen\s*\(\s*(?:request\.[a-zA-Z_]+|[a-zA-Z_]*(?:file)?path[a-zA-Z_]*|filename|filepath)\b",
        "languages": ["python"],
        "severity": "medium",
        "title": "open() on user-controlled path",
        "cwe": "CWE-22",
        "message": "open() on an unsanitized path variable allows path traversal.",
        "confidence": 60,
        "kind": "sink",
        "hypothesis": [
            {"attack": "lfi", "endpoint_guess": "/", "param_guess": "file"},
        ],
    },
    # ------------------------------------------------------------------
    # JavaScript / TypeScript sinks
    # ------------------------------------------------------------------
    {
        "id": "js_eval",
        "pattern": r"\beval\s*\(",
        "languages": ["javascript"],
        "severity": "high",
        "title": "eval() usage",
        "cwe": "CWE-95",
        "message": "eval() on attacker-influenced input enables code injection.",
        "confidence": 70,
        "kind": "sink",
        "hypothesis": [
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "q"},
        ],
    },
    {
        "id": "js_new_function",
        "pattern": r"\bnew\s+Function\s*\(",
        "languages": ["javascript"],
        "severity": "high",
        "title": "new Function() usage",
        "cwe": "CWE-95",
        "message": "new Function() is eval-equivalent code injection.",
        "confidence": 70,
        "kind": "sink",
    },
    {
        "id": "js_document_write",
        "pattern": r"\bdocument\.write(?:ln)?\s*\(",
        "languages": ["javascript"],
        "severity": "medium",
        "title": "document.write()",
        "cwe": "CWE-79",
        "message": "document.write with unsanitized data is DOM XSS.",
        "confidence": 65,
        "kind": "sink",
    },
    {
        "id": "js_innerhtml_var",
        "pattern": r"\.innerHTML\s*=\s*[^'\"\s]",
        "languages": ["javascript"],
        "severity": "medium",
        "title": "innerHTML assigned a variable",
        "cwe": "CWE-79",
        "message": "innerHTML assigned non-literal data is DOM XSS.",
        "confidence": 65,
        "kind": "sink",
    },
    {
        "id": "js_dangerously_set_html",
        "pattern": r"\bdangerouslySetInnerHTML\b",
        "languages": ["javascript"],
        "severity": "medium",
        "title": "dangerouslySetInnerHTML",
        "cwe": "CWE-79",
        "message": "dangerouslySetInnerHTML with unsanitized data is XSS.",
        "confidence": 60,
        "kind": "sink",
    },
    {
        "id": "js_child_process_exec",
        "pattern": r"\bchild_process\.(?:exec|execSync|execFile|spawn)\s*\(",
        "languages": ["javascript"],
        "severity": "high",
        "title": "child_process exec",
        "cwe": "CWE-78",
        "message": "child_process.exec with unsanitized input is command injection.",
        "confidence": 78,
        "kind": "sink",
        "hypothesis": [
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "cmd"},
        ],
    },
    {
        "id": "js_jwt_hardcoded_secret",
        "pattern": r"\bjwt\.verify\s*\([^)]*['\"][^'\"]{6,}['\"]",
        "languages": ["javascript"],
        "severity": "high",
        "title": "jwt.verify with hardcoded secret",
        "cwe": "CWE-798",
        "message": "Hardcoded JWT secret means tokens are forgeable.",
        "confidence": 80,
        "kind": "sink",
    },
    {
        "id": "js_cors_wildcard_credentials",
        "pattern": r"\bcors\s*\([^)]*origin\s*:\s*['\"]\*['\"][^)]*credentials\s*:\s*true",
        "languages": ["javascript"],
        "severity": "high",
        "title": "CORS wildcard origin with credentials",
        "cwe": "CWE-942",
        "message": "cors({origin:'*', credentials:true}) exposes authenticated responses cross-origin.",
        "confidence": 85,
        "kind": "sink",
    },
    # ------------------------------------------------------------------
    # PHP sinks
    # ------------------------------------------------------------------
    {
        "id": "php_eval",
        "pattern": r"\beval\s*\(",
        "languages": ["php"],
        "severity": "critical",
        "title": "eval() usage",
        "cwe": "CWE-95",
        "message": "eval() on attacker-influenced input is code injection.",
        "confidence": 75,
        "kind": "sink",
    },
    {
        "id": "php_cmd_exec",
        "pattern": r"\b(?:system|exec|shell_exec|passthru)\s*\(",
        "languages": ["php"],
        "severity": "high",
        "title": "PHP command execution function",
        "cwe": "CWE-78",
        "message": "system/exec/shell_exec/passthru with unsanitized input is command injection.",
        "confidence": 78,
        "kind": "sink",
        "hypothesis": [
            {"attack": "command_injection", "endpoint_guess": "/", "param_guess": "cmd"},
        ],
    },
    {
        "id": "php_unserialize",
        "pattern": r"\bunserialize\s*\(",
        "languages": ["php"],
        "severity": "high",
        "title": "unserialize() usage",
        "cwe": "CWE-502",
        "message": "unserialize on untrusted data enables object injection.",
        "confidence": 75,
        "kind": "sink",
    },
    {
        "id": "php_sql_concat",
        "pattern": r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\$_(?:GET|POST|REQUEST|COOKIE)|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\.\s*|\.\s*\$_(?:GET|POST|REQUEST|COOKIE)",
        "languages": ["php"],
        "severity": "high",
        "title": "SQL concatenated with request input",
        "cwe": "CWE-89",
        "message": "$_GET/$_POST concatenated into SQL is SQL injection.",
        "confidence": 78,
        "kind": "sink",
        "hypothesis": [
            {"attack": "sqli", "endpoint_guess": "/", "param_guess": "id"},
        ],
    },
    {
        "id": "php_move_uploaded_file",
        "pattern": r"\bmove_uploaded_file\s*\(",
        "languages": ["php"],
        "severity": "high",
        "title": "move_uploaded_file without validation",
        "cwe": "CWE-434",
        "message": "move_uploaded_file without extension/MIME checks allows webshell upload.",
        "confidence": 65,
        "kind": "sink",
        "hypothesis": [
            {"attack": "file_upload", "endpoint_guess": "/upload", "param_guess": "file"},
        ],
    },
    # ------------------------------------------------------------------
    # Java sinks
    # ------------------------------------------------------------------
    {
        "id": "java_runtime_exec",
        "pattern": r"\bRuntime\.getRuntime\(\)\.exec\s*\(",
        "languages": ["java"],
        "severity": "high",
        "title": "Runtime.exec()",
        "cwe": "CWE-78",
        "message": "Runtime.exec with unsanitized input is command injection.",
        "confidence": 78,
        "kind": "sink",
    },
    {
        "id": "java_object_deser",
        "pattern": r"\bObjectInputStream\b|\breadObject\s*\(",
        "languages": ["java"],
        "severity": "high",
        "title": "Java native deserialization",
        "cwe": "CWE-502",
        "message": "ObjectInputStream.readObject on untrusted data is deserialization RCE.",
        "confidence": 72,
        "kind": "sink",
    },
    {
        "id": "java_sql_concat",
        "pattern": r"\bexecute(?:Query|Update)?\s*\([^)]*\+",
        "languages": ["java"],
        "severity": "high",
        "title": "SQL via string concatenation",
        "cwe": "CWE-89",
        "message": "Statement.execute with concatenated SQL is SQL injection.",
        "confidence": 72,
        "kind": "sink",
        "hypothesis": [
            {"attack": "sqli", "endpoint_guess": "/", "param_guess": "id"},
        ],
    },
    {
        "id": "java_weak_hash",
        "pattern": r"(?i)\bMessageDigest\.getInstance\s*\(\s*\"(?:md5|sha-?1)\"",
        "languages": ["java"],
        "severity": "medium",
        "title": "MD5/SHA1 MessageDigest",
        "cwe": "CWE-327",
        "message": "MD5/SHA1 are broken for password hashing.",
        "confidence": 78,
        "kind": "sink",
    },
    # ------------------------------------------------------------------
    # Cross-language
    # ------------------------------------------------------------------
    {
        "id": "x_weak_password_hash",
        "pattern": r"(?i)\bhashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]",
        "languages": ["python", "javascript"],
        "severity": "medium",
        "title": "Weak password hash (MD5/SHA1)",
        "cwe": "CWE-327",
        "message": "MD5/SHA1 are unsuitable for password hashing; use bcrypt/argon2.",
        "confidence": 72,
        "kind": "sink",
    },
    {
        "id": "x_des_ecb",
        "pattern": r"(?i)\b(?:des|3des|desede)\b[^\n]*\becb\b|\bDES\.new\b|MODE_ECB|/ECB/",
        "languages": None,
        "severity": "high",
        "title": "DES/ECB cipher",
        "cwe": "CWE-327",
        "message": "DES and ECB mode are cryptographically broken.",
        "confidence": 75,
        "kind": "sink",
    },
    {
        "id": "x_hardcoded_admin",
        "pattern": r"(?i)\buser(?:name)?\b\s*[:=]\s*['\"]admin['\"]|\badmin\b\s*[:=]\s*['\"](?:admin|password|123456)['\"]",
        "languages": None,
        "severity": "medium",
        "title": "Hardcoded admin credential",
        "cwe": "CWE-798",
        "message": "Hardcoded admin/password style credential pair.",
        "confidence": 65,
        "kind": "secret",
        "hypothesis": [
            {"attack": "admin_access", "endpoint_guess": "/admin"},
        ],
    },
    {
        "id": "x_todo_marker",
        "pattern": r"\b(?:TODO|FIXME|HACK|XXX)\b",
        "languages": None,
        "severity": "info",
        "title": "TODO/FIXME marker",
        "cwe": "CWE-546",
        "message": "Suspicious comment marker; review for unfinished security work.",
        "confidence": 40,
        "kind": "sink",
    },
]


def _compile(rule: dict[str, Any]) -> dict[str, Any]:
    out = dict(rule)
    flags = re.IGNORECASE if out.pop("ignorecase", False) else 0
    out["pattern"] = re.compile(out["pattern"], flags)
    if "exclude" in out and out["exclude"] is not None:
        out["exclude"] = re.compile(out["exclude"])
    return out


_COMPILED = [_compile(r) for r in RULES]

#: Compiled secrets rules (introspectable by tests / extensions).
SECRETS_RULES: list[dict[str, Any]] = [r for r in _COMPILED if r["kind"] == "secret"]
#: Compiled dangerous-sink rules.
SINK_RULES: list[dict[str, Any]] = [r for r in _COMPILED if r["kind"] == "sink"]

_RULE_BY_ID = {r["id"]: r for r in _COMPILED}


def _language_for(path: str) -> str:
    return EXT_LANGUAGE.get(os.path.splitext(path)[1].lower(), "unknown")


def _looks_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def _trim(text: str, limit: int = 200) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def audit_source(path: str, max_file_bytes: int = 400_000) -> list[dict[str, Any]]:
    """Walk ``path`` and apply the rule table to every text source file.

    Returns a list of JSON-serializable finding dicts:
    ``{id, title, severity, file, line, evidence, rule, cwe, confidence,
    language}``.
    """
    findings: list[dict[str, Any]] = []
    root = os.path.abspath(path)
    if not os.path.exists(root):
        return findings

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size == 0 or size > max_file_bytes:
                continue
            language = _language_for(full)
            try:
                with open(full, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if _looks_binary(raw):
                continue
            text = raw.decode("utf-8", errors="replace")
            rel = os.path.relpath(full, root).replace(os.sep, "/")

            for lineno, line in enumerate(text.splitlines(), start=1):
                for rule in _COMPILED:
                    langs = rule["languages"]
                    if langs is not None and language not in langs:
                        continue
                    match = rule["pattern"].search(line)
                    if not match:
                        continue
                    if rule.get("exclude") and rule["exclude"].search(line):
                        continue
                    findings.append(
                        {
                            "id": f"{rule['id']}::{rel}::{lineno}",
                            "title": rule["title"],
                            "severity": rule["severity"],
                            "file": rel,
                            "line": lineno,
                            "evidence": _trim(line),
                            "rule": rule["id"],
                            "cwe": rule["cwe"],
                            "confidence": rule["confidence"],
                            "language": language,
                        }
                    )
    return findings


_SEMGREP_SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
}


def run_semgrep(path: str, timeout: int = 300) -> list[dict[str, Any]]:
    """Run semgrep (if installed) over ``path`` and normalize results.

    Returns findings in the same shape as :func:`audit_source`. Returns []
    when semgrep is absent or fails for any reason. Never raises.
    """
    try:
        if not shutil.which("semgrep"):
            return []
        proc = subprocess.run(
            ["semgrep", "--config", "auto", "--json", "--quiet", path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        data = json.loads(proc.stdout or "{}")
        findings: list[dict[str, Any]] = []
        for res in data.get("results", []) or []:
            extra = res.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            cwe = metadata.get("cwe", "")
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else ""
            fpath = str(res.get("path", "")).replace(os.sep, "/")
            line = int((res.get("start") or {}).get("line", 0) or 0)
            sev_raw = str(extra.get("severity", "WARNING")).upper()
            findings.append(
                {
                    "id": f"semgrep::{res.get('check_id', 'unknown')}::{fpath}::{line}",
                    "title": str(res.get("check_id", "semgrep finding")),
                    "severity": _SEMGREP_SEVERITY.get(sev_raw, "medium"),
                    "file": fpath,
                    "line": line,
                    "evidence": _trim(str(extra.get("message", ""))),
                    "rule": f"semgrep:{res.get('check_id', 'unknown')}",
                    "cwe": str(cwe),
                    "confidence": 70,
                    "language": _language_for(fpath),
                }
            )
        return findings
    except Exception:
        return []


def to_hypotheses(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert source findings into live black-box test hints.

    Each hint: ``{attack, endpoint_guess, param_guess?, source_file,
    source_line, rule}``. Returns [] when nothing maps.
    """
    hints: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for finding in findings or []:
        rule = _RULE_BY_ID.get(str(finding.get("rule", "")))
        if not rule:
            continue
        for hyp in rule.get("hypothesis") or []:
            hint = dict(hyp)
            key = (
                hint.get("attack", ""),
                hint.get("endpoint_guess", ""),
                str(finding.get("file", "")),
                int(finding.get("line", 0) or 0),
            )
            if key in seen:
                continue
            seen.add(key)
            hint["source_file"] = finding.get("file", "")
            hint["source_line"] = finding.get("line", 0)
            hint["rule"] = rule["id"]
            hints.append(hint)
    return hints


def summarize(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Count findings by severity."""
    counts = {sev: 0 for sev in _SEVERITIES}
    total = 0
    for finding in findings or []:
        sev = str(finding.get("severity", "info")).lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
        total += 1
    counts["total"] = total
    return counts
