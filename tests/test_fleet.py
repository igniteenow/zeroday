"""Fleet layer proof: coordination, worker isolation, lead-following,
validator gating — all without touching the network."""

from zeroday.attack import _REGISTRY, AttackModule
from zeroday.findings import Evidence, Finding
from zeroday.fleet import Coordinator, Ledger, Task, Validator, run_fleet

import pytest


@pytest.fixture(autouse=True)
def _clean_fakes():
    """Fake fleet modules must not leak into the global registry."""
    before = set(_REGISTRY)
    yield
    for name in [n for n in _REGISTRY if n not in before]:
        _REGISTRY.pop(name, None)


def _finding(title, tag):
    return Finding(title=title, severity="low", category="test",
                   endpoint="/t", description="t", remediation="t",
                   evidence=Evidence(method="GET", url="/t", status=200,
                                     response_headers={}, response_body="t"),
                   confidence="suspected", tags=[tag])


def _mk(name, title, tag):
    """Register a fake module whose run() lives on the CLASS (the fleet
    instantiates fresh per task — the short-lived-worker contract)."""
    class _M(AttackModule):
        def run(self, ctx):
            return [_finding(title, tag)]
    _M.name = name
    _M.description = "t"
    _M.category = "test"
    _REGISTRY[name] = _M()


def _ctx_factory(task):
    class _C:
        surface = []
        endpoints = []

        class client:
            rate_limit = 0.1
    return _C()


def test_fleet_runs_all_tasks_and_collects():
    _mk("fleet_a", "alpha", "a")
    _mk("fleet_b", "beta", "b")
    out = run_fleet(_ctx_factory, [], enabled_modules=["fleet_a", "fleet_b"])
    titles = {f.title for f in out["findings"]}
    assert titles == {"alpha", "beta"}
    assert out["tasks_run"] == 2


def test_fleet_worker_death_does_not_sink_the_fleet():
    _mk("fleet_ok", "alive", "ok")

    class _Boom(AttackModule):
        def run(self, ctx):
            raise RuntimeError("worker died")
    _Boom.name = "fleet_boom"
    _Boom.description = "t"
    _Boom.category = "test"
    _REGISTRY["fleet_boom"] = _Boom()

    coord = Coordinator(enabled_modules=["fleet_boom", "fleet_ok"])
    findings = coord.run(_ctx_factory, [])
    assert [f.title for f in findings] == ["alive"]
    assert any(m == "fleet_boom" for m, _ in coord.errors)


def test_fleet_follows_leads():
    ledger = Ledger()

    class _Seed(AttackModule):
        def run(self, ctx):
            ledger.add_lead(Task(module="fleet_leaf"))
            return [_finding("seed", "seed")]
    _Seed.name = "fleet_seed"
    _Seed.description = "t"
    _Seed.category = "test"
    _REGISTRY["fleet_seed"] = _Seed()

    _mk("fleet_leaf", "leaf", "leaf")

    coord = Coordinator(enabled_modules=["fleet_seed"])
    coord.ledger = ledger
    findings = coord.run(_ctx_factory, [])
    titles = {f.title for f in findings}
    assert "seed" in titles and "leaf" in titles


def test_validator_downgrades_unreproducible():
    f = _finding("maybe", "v")
    f.confidence = "confirmed"
    out = Validator(lambda _f: False).validate([f])
    assert out[0].confidence == "suspected"
    out2 = Validator(lambda _f: True).validate([f])
    assert out2[0].confidence == "confirmed"


def test_ledger_dedups_leads():
    ledger = Ledger()
    t = Task(module="x")
    assert ledger.add_lead(t) is True
    assert ledger.add_lead(t) is False
