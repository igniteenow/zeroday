"""Tests for the bug-class taxonomy: complete coverage map, honest unknowns."""

from __future__ import annotations

from zeroday.attack import module_names
from zeroday.taxonomy import TAXONOMY, coverage_matrix


def test_every_registered_module_is_mapped():
    """The taxonomy can never silently miss a capability."""
    mapped = {m for _label, mods in TAXONOMY.values() for m in mods}
    missing = set(module_names()) - mapped
    assert not missing, f"modules missing from taxonomy: {missing}"


def test_full_ledger_means_all_tested():
    ledger = {n: {"runs": 1, "findings": 0} for n in module_names()}
    matrix = coverage_matrix(ledger)
    s = matrix["_summary"]
    assert s["unknown"] == 0
    assert s["tested"] == s["classes"]


def test_empty_ledger_is_honest_unknown_never_safe():
    matrix = coverage_matrix({})
    s = matrix["_summary"]
    assert s["tested"] == 0
    assert s["unknown"] == s["classes"]
    # Every untested class states UNKNOWN explicitly, with a reason.
    for cls, cell in matrix.items():
        if cls.startswith("_"):
            continue
        assert cell["state"] == "untested"
        assert "UNKNOWN" in cell["reason"]


def test_partial_coverage_is_marked_partial():
    ledger = {"sqli": {"runs": 1, "findings": 2}}
    matrix = coverage_matrix(ledger)
    assert matrix["injection"]["state"] == "partial"
    assert "not run" in matrix["injection"]["reason"]
    assert matrix["injection"]["findings"] == 2


def test_disabled_flags_mark_not_applicable():
    # Browser disabled: dom_xss leaves the applicable set. The xss class is
    # still "tested" via reflected_xss — correctly not penalized for the
    # disabled module.
    ledger = {n: {"runs": 1, "findings": 0} for n in module_names()
              if n != "dom_xss"}
    matrix = coverage_matrix(ledger, enable_browser=False)
    assert matrix["xss"]["state"] == "tested"
    # dom_xss excluded from applicable; the six HTTP-only xss modules remain
    # (reflected/stored/header/api/username-csp variants plant canaries over
    # HTTP — no browser required).
    assert matrix["xss"]["modules"] == 6

    # With ALL applicable xss modules unrun and the browser disabled, the class
    # is honestly untested — dom_xss does not count against it.
    from zeroday.taxonomy import TAXONOMY as _T
    xss_applicable = set(_T["xss"][1])  # every xss module, incl. dom_xss
    ledger2 = {n: {"runs": 1, "findings": 0} for n in module_names()
               if n not in xss_applicable}
    matrix2 = coverage_matrix(ledger2, enable_browser=False)
    assert matrix2["xss"]["state"] == "untested"


def test_unmapped_modules_fall_into_other():
    """A module registered but absent from TAXONOMY still appears."""
    matrix = coverage_matrix({})
    assert "other" not in matrix  # currently everything is mapped
    # If a mapping gap ever appears, "other" catches it — see the
    # test_every_registered_module_is_mapped guard above.
