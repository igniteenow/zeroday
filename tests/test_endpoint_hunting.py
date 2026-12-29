"""Tests for endpoint behavior profiling, stack-aware hunting, and the
watch daemon's endpoint-drop + CVE-drop triggers.

No network: FakeClient implements the HttpClient surface the modules use.
"""

from __future__ import annotations

from zeroday.attack import AttackContext
from zeroday.attacks.endpoint_behavior import EndpointBehavior
from zeroday.daemon import WatchDaemon, diff_cycles
from zeroday.research import ResearchEngine
from zeroday.stackmap import detect_stacks, stack_hypotheses, stack_notes


class FakeResp:
    def __init__(self, url: str, body="", status: int = 200, headers: dict | None = None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.text = body
        self.cookies = []


class FakeClient:
    """Routes on (method, url, sorted-headers) so override proofs are exact."""

    def __init__(self, base: str) -> None:
        self.base_url = base
        self.routes = {}

    def add(self, method: str, url: str, resp: FakeResp, headers: dict | None = None) -> None:
        self.routes[(method, url, tuple(sorted((headers or {}).items())))] = resp

    def get(self, url: str, **kw):
        return self.routes.get(("GET", url, tuple(sorted((kw.get("headers") or {}).items()))))

    def post(self, url: str, **kw):
        return self.routes.get(("POST", url, tuple(sorted((kw.get("headers") or {}).items()))))

    def request(self, method: str, url: str, **kw):
        return self.routes.get(
            (method, url, tuple(sorted((kw.get("headers") or {}).items()))))


def _ctx(client: FakeClient, endpoints=None, session=None) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=endpoints or [],
                         info={}, target=client.base_url, session=session)


# --------------------------------------------------------- endpoint behavior

def test_anonymous_delete_on_live_resource_is_confirmed():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/api/item/1", FakeResp("u", '{"id":1}', 200))
    client.add("DELETE", "http://t.local/api/item/1", FakeResp("u", "", 204))
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/api/item/1"]))
    assert any("Anonymous DELETE" in f.title and f.confidence == "confirmed"
               and f.severity == "high" for f in findings)


def test_method_based_access_bypass_detected():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/admin", FakeResp("u", "denied", 403))
    client.add("POST", "http://t.local/admin", FakeResp("u", "welcome", 200))
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/admin"]))
    assert any("Method-based access control bypass" in f.title
               and f.confidence == "confirmed" for f in findings)


def test_method_override_honored_is_confirmed():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/api/x", FakeResp("u", "data", 200))
    client.add("DELETE", "http://t.local/api/x", FakeResp("u", "nope", 405))
    client.add("POST", "http://t.local/api/x", FakeResp("u", "deleted", 200),
               headers={"X-HTTP-Method-Override": "DELETE"})
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/api/x"]))
    assert any("method override honored" in f.title
               and f.confidence == "confirmed" for f in findings)


def test_hidden_verbs_from_options_allow():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/api/y", FakeResp("u", "data", 200))
    client.add("OPTIONS", "http://t.local/api/y",
               FakeResp("u", "", 200, headers={"Allow": "GET, PUT, DELETE"}))
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/api/y"]))
    assert any("Hidden verbs advertised" in f.title for f in findings)


def test_xml_parser_split_flags_xxe_lead():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/api/z", FakeResp("u", "data", 200))
    client.add("POST", "http://t.local/api/z", FakeResp("u", "ok", 200),
               headers={"Content-Type": "application/json"})
    client.add("POST", "http://t.local/api/z",
               FakeResp("u", "SAXParseException: premature end", 500),
               headers={"Content-Type": "application/xml"})
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/api/z"]))
    assert any("XML parser reachable" in f.title and f.confidence == "suspected"
               for f in findings)


def test_no_behavioral_diff_no_findings():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/ok", FakeResp("u", "data", 200))
    findings = EndpointBehavior.run(_ctx(client, endpoints=["/ok"]))
    assert not [f for f in findings if f.confidence == "confirmed"]


# -------------------------------------------------------------------- stackmap

def test_detect_stacks_from_fingerprint():
    assert detect_stacks(["Java (Tomcat)", "nginx"]) == ["java"]
    assert detect_stacks(["PHP", "Node.js (Express)"]) == ["php", "node"]
    assert detect_stacks(["nothing-known"]) == []


def test_stack_hypotheses_prioritize_stack_bugs():
    mods = dict(stack_hypotheses(["Java (Spring)"]))
    assert "deserialization" in mods and "ssti" in mods
    mods = dict(stack_hypotheses(["Python (Flask)"]))
    assert "ssti" in mods and "command_injection" in mods


def test_stack_notes_include_os_guidance():
    notes = stack_notes(["ASP.NET (IIS/Windows)"], "Windows")
    assert any("IIS short-name" in n for n in notes)
    notes = stack_notes(["PHP"], "Linux (Ubuntu)")
    assert any("/etc/passwd" in n for n in notes)


def test_engine_generates_stack_hypotheses():
    from zeroday.engine import ReasoningEngine
    info = {"tech": ["Java (Tomcat)"], "waf": [], "endpoints": [], "surface": [],
            "headers": {}, "os": "Linux (Ubuntu)"}
    out = ReasoningEngine().analyze(info, "http://t.local")
    classes = {h.attack_class for h in out["hypotheses"]}
    assert "deserialization" in classes  # Java stack hypothesis fired


# ------------------------------------------------------------- research watch

def test_recent_cves_queries_publication_window():
    calls = []

    def fetcher(url, params, timeout):
        calls.append(params)
        return {"vulnerabilities": [{"cve": {
            "id": "CVE-2026-9999", "published": "2026-12-20T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "RCE in the thing"}]}}]}

    eng = ResearchEngine(fetcher=fetcher)
    notes = eng.recent_cves(["server: nginx/1.18.0"], days=7)
    assert calls and "pubStartDate" in calls[0] and "pubEndDate" in calls[0]
    assert notes[0].hits[0]["id"] == "CVE-2026-9999"
    assert notes[0].status == "ok"


def test_recent_cves_fail_closed_offline():
    eng = ResearchEngine(fetcher=lambda *a, **k: None)
    notes = eng.recent_cves(["server: nginx/1.18.0"])
    assert notes[0].status == "unavailable"


# ------------------------------------------------------------------ daemon

def test_cve_watch_records_only_new(tmp_path, monkeypatch):
    from zeroday.research import ResearchNote

    class FakeEng:
        def __init__(self):
            self.notes = []

        def recent_cves(self, tech):
            n = ResearchNote(trigger="t", query="nginx", source="nvd")
            n.hits = [{"id": "CVE-2026-1", "published": "", "description": "d"}]
            return [n]

    monkeypatch.setattr("zeroday.research.ResearchEngine", FakeEng)
    d = WatchDaemon("http://t.local", state_dir=str(tmp_path))
    state: dict = {}
    first = d._cve_watch(["nginx"], state)
    assert len(first) == 1 and first[0]["cve"] == "CVE-2026-1"
    assert d._cve_watch(["nginx"], state) == []  # known now — not re-reported


def test_diff_reports_added_endpoints():
    diff = diff_cycles({}, {}, ["/a"], ["/a", "/b"])
    assert diff["endpoints_added"] == ["/b"]
    assert diff["endpoints_removed"] == []
