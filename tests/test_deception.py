"""Tests for zeroday.deception — honeypot/tarpit resistance."""

from __future__ import annotations

import pytest

from zeroday.deception import (
    TARPIT_WINDOW,
    TarpitDetector,
    deception_score,
    looks_like_fake_win,
)


# ---------------------------------------------------------------------- #
# looks_like_fake_win
# ---------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "body",
    [
        "uid=0(root) gid=0(root) groups=0(root)",
        "root@target:/var/www# ",
        "root:$ ",
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "Microsoft Windows [Version 10.0]\nC:\\Users\\victim> ",
    ],
)
def test_fake_win_patterns(body):
    assert looks_like_fake_win(body)


@pytest.mark.parametrize(
    "body",
    [
        "<html><body>Welcome to our store</body></html>",
        "uid=1000(www-data) gid=33(www-data)",  # not root
        "user@host:~$ ",
        "",
    ],
)
def test_fake_win_negatives(body):
    assert not looks_like_fake_win(body)


# ---------------------------------------------------------------------- #
# deception_score
# ---------------------------------------------------------------------- #

def test_score_fake_root_shell_body():
    score, reasons = deception_score(
        {
            "body": "uid=0(root) gid=0(root) groups=0(root)",
            "headers": {"Server": "Apache"},
            "status": 200,
            "elapsed_s": 0.12,
            "url": "https://example.com/shell",
        }
    )
    assert score >= 40
    assert any("fake-win" in r for r in reasons)


def test_score_honeypot_marker():
    score, reasons = deception_score(
        {"body": "Powered by Cowrie SSH honeypot", "headers": {}, "status": 200}
    )
    assert score >= 45
    assert any("honeypot marker" in r for r in reasons)


def test_score_canned_passwd_in_200():
    body = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    )
    score, reasons = deception_score({"body": body, "headers": {}, "status": 200})
    assert score >= 25
    assert any("passwd" in r for r in reasons)


def test_score_tarpit_timing_vs_prior_median():
    score, reasons = deception_score(
        {"body": "ok", "headers": {}, "status": 200, "elapsed_s": 12.0, "prior_median": 0.5}
    )
    assert score >= 20
    assert any("tarpit" in r for r in reasons)


def test_score_inconsistent_banners():
    score, reasons = deception_score(
        {
            "body": "<title>Welcome to nginx!</title>",
            "headers": {"Server": "Apache/2.4.41"},
            "status": 200,
        }
    )
    assert score >= 15
    assert any("banner" in r for r in reasons)


def test_score_clamped_to_100():
    body = (
        "uid=0(root) cowrie root:x:0:0:r:/r:/bin/bash\ndaemon:x:1:1:d:/u:/u/n\n"
    )
    score, _ = deception_score(
        {
            "body": body,
            "headers": {"Server": "Apache"},
            "status": 200,
            "elapsed_s": 60.0,
            "prior_median": 0.1,
        }
    )
    assert 0 <= score <= 100


def test_clean_observation_scores_low():
    score, reasons = deception_score(
        {
            "body": "<html><body>Search results for 'q'</body></html>",
            "headers": {"Server": "nginx/1.24.0"},
            "status": 200,
            "elapsed_s": 0.21,
            "url": "https://example.com/search?q=q",
        }
    )
    assert score < 20
    assert reasons == []


# ---------------------------------------------------------------------- #
# TarpitDetector
# ---------------------------------------------------------------------- #

def test_tarpit_detector_increasing_timings():
    detector = TarpitDetector()
    result = None
    for t in [0.5, 0.8, 1.2, 2.0, 3.5, 6.0, 11.0, 20.0]:
        result = detector.observe(t)
    assert result == "tarpit-suspected"


def test_tarpit_detector_stable_timings_no_fire():
    detector = TarpitDetector()
    results = [detector.observe(0.4 + (i % 3) * 0.01) for i in range(TARPIT_WINDOW + 4)]
    assert all(r is None for r in results)


def test_tarpit_detector_not_monotonic_no_fire():
    detector = TarpitDetector()
    results = [detector.observe(t) for t in [1.0, 2.0, 1.5, 3.0, 4.0, 5.0, 6.0, 7.0]]
    assert all(r is None for r in results)


def test_tarpit_detector_insufficient_samples():
    detector = TarpitDetector()
    assert detector.observe(0.5) is None
    assert detector.observe(1.0) is None


def test_tarpit_detector_reset():
    detector = TarpitDetector()
    for t in [0.5, 0.8, 1.2, 2.0, 3.5, 6.0, 11.0, 20.0]:
        detector.observe(t)
    detector.reset()
    assert detector.observe(30.0) is None
