"""Tests for the business-logic capability pack (attacks/logic.py).

Pure-logic tests: Z85 codec correctness, module registration, taxonomy
coverage, and the forged-coupon generator's shape. No network.
"""

from __future__ import annotations

from zeroday.attacks.logic import (
    _forged_coupons,
    _z85_encode,
    _Z85_ALPHABET,
)
from zeroday.attack import get_module, module_names
from zeroday.taxonomy import TAXONOMY


def test_z85_round_trip_reference_vector():
    # Juice Shop's own coupon codec: "DEC26-99" -> l}6D#hz3{H (documented).
    assert _z85_encode(b"DEC26-99") == "l}6D#hz3{H"


def test_z85_length_and_alphabet():
    code = _z85_encode(b"JAN27-80")
    assert len(code) == 10  # 8 bytes -> 10 Z85 chars
    assert all(c in _Z85_ALPHABET for c in code)


def test_z85_rejects_bad_length():
    import pytest
    with pytest.raises(ValueError):
        _z85_encode(b"DEC26-9")  # 7 bytes — not a multiple of 4


def test_forged_coupons_have_high_discounts():
    coupons = _forged_coupons()
    assert coupons, "generator must emit coupons"
    for code, plain in coupons:
        discount = int(plain.rsplit("-", 1)[1])
        assert discount >= 80
        assert len(code) == 10


def test_forged_coupons_deduped():
    plains = [p for _, p in _forged_coupons()]
    assert len(plains) == len(set(plains))


def test_modules_registered():
    # @register instantiates classes; the registry holds ready-to-run instances.
    assert type(get_module("business_logic")).__name__ == "BusinessLogic"
    assert type(get_module("registration_abuse")).__name__ == "RegistrationAbuse"
    assert type(get_module("stored_xss")).__name__ == "SecondOrderXSS"


def test_module_count_includes_new_pack():
    names = module_names()
    for name in ("business_logic", "registration_abuse", "stored_xss"):
        assert name in names


def test_taxonomy_covers_new_modules():
    bl = TAXONOMY["business_logic"][1]
    assert "business_logic" in bl
    auth = TAXONOMY["auth"][1]
    assert "registration_abuse" in auth
    xss = TAXONOMY["xss"][1]
    assert "stored_xss" in xss


def test_business_logic_requires_session():
    """Without an authenticated session the module must produce nothing."""
    class _Client:
        base_url = "http://127.0.0.1:1"
    class _Ctx:
        client = _Client()
        surface = []
        endpoints = []
        info = {}
        session = None
        raw = None
        llm = None
        target = "http://127.0.0.1:1"
        config = {}
        browser = None
    out = get_module("business_logic").run(_Ctx())
    assert out == []


def test_benchmark_signatures_cover_new_classes():
    from zeroday.benchmark import CHALLENGE_SIGNATURES
    for key in ("negativeOrderChallenge", "forgedCouponChallenge",
                "forgedReviewChallenge", "freeDeluxeChallenge",
                "basketManipulateChallenge", "productTamperingChallenge",
                "storedXssChallenge", "duplicateRegistrationChallenge"):
        assert key in CHALLENGE_SIGNATURES, key
        assert CHALLENGE_SIGNATURES[key]["patterns"], key
