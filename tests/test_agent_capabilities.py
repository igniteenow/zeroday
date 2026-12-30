"""Tests for the agent-capability layer: payload mutation, exhaustive code
reading, web research parsing, and tool wiring in the agent shell.

No network: webresearch parsing is tested against fixture HTML.
"""

from __future__ import annotations

import base64

from zeroday import codereader
from zeroday.agent_shell import ToolExecutor, build_tool_schemas
from zeroday.payloads import mutate, mutate_table
from zeroday.webresearch import _clean, _unwrap_ddg, _RESULT_RE


# ------------------------------------------------------------------- payloads

def test_mutate_battery_covers_all_wire_forms():
    labels = [label for label, _ in mutate("{{7*7}}")]
    for expected in ("raw", "url", "double-url", "utf8-percent", "base64",
                     "hex", "html-entities", "unicode-escapes", "mixed-case",
                     "null-byte", "overlong-utf8"):
        assert expected in labels


def test_mutate_forms_are_correct():
    forms = dict(mutate("<script>"))
    assert forms["url"] == "%3Cscript%3E"
    assert forms["double-url"] == "%253Cscript%253E"
    assert forms["base64"] == base64.b64encode(b"<script>").decode()
    assert forms["html-entities"] == "&#60;&#115;&#99;&#114;&#105;&#112;&#116;&#62;"
    assert forms["mixed-case"] == "<ScRiPt>"
    assert forms["raw"] == "<script>"


def test_overlong_utf8_encodes_ascii_as_two_bytes():
    forms = dict(mutate("<"))
    assert forms["overlong-utf8"] == b"\xc0\xbc"  # overlong form of 0x3C


def test_mutate_table_is_json_friendly():
    rows = mutate_table("x")
    assert all(isinstance(r["label"], str) and isinstance(r["form"], str) for r in rows)


# ----------------------------------------------------------------- codereader

def test_read_lines_pages_to_complete(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("".join(f"line {i}\n" for i in range(1, 951)))  # 950 lines
    seen = set()
    start = 1
    while True:
        page = codereader.read_lines(str(f), start=start, count=400)
        for row in page["lines"]:
            n, _, text = row.partition("|")
            seen.add(int(n))
            assert text.strip() == f"line {int(n)}"
        if page["complete"]:
            break
        start = page["next_start"]
    assert seen == set(range(1, 951))  # every single line, none skipped


def test_read_lines_reports_progress(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x\n" * 100)
    page = codereader.read_lines(str(f), start=1, count=40)
    assert page["pct_read"] == 40.0
    assert page["next_start"] == 41
    assert page["complete"] is False


def test_read_lines_binary_is_accounted_not_crashing(tmp_path):
    f = tmp_path / "blob.bin"
    f.write_bytes(b"\x00\x01\x02" * 100)
    page = codereader.read_lines(str(f))
    assert page["complete"] is True
    assert "error" in page


def test_list_source_files_skips_noise_and_marks_binary(tmp_path):
    (tmp_path / "main.py").write_text("print('hi')\n")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00")
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "junk.js").write_text("//\n")
    files = codereader.list_source_files(str(tmp_path))
    rels = [f["rel"] for f in files]
    assert "main.py" in rels
    assert not any("node_modules" in r for r in rels)
    assert next(f for f in files if f["rel"] == "logo.png")["binary"] is True


def test_coverage_tracks_full_reads(tmp_path):
    (tmp_path / "a.py").write_text("1\n2\n3\n")
    (tmp_path / "b.py").write_text("1\n2\n")
    cov = codereader.Coverage(str(tmp_path))
    cov.record(str(tmp_path / "a.py"), 3)
    cov.record(str(tmp_path / "b.py"), 1)
    status = cov.status()
    assert status["files"] == 2
    assert status["fully_read"] == 1
    assert status["unread"] == ["b.py"]


# ---------------------------------------------------------------- webresearch

_DDG_FIXTURE = '''
<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fssti">
SSTI in Jinja2</a>
<a class="result__snippet">How to escalate {{7*7}} to RCE in Jinja2 templates.</a>
'''


def test_ddg_result_regex_parses_fixture():
    rows = _RESULT_RE.findall(_DDG_FIXTURE)
    assert len(rows) == 1
    url, title, snippet = rows[0]
    assert "example.com" in _unwrap_ddg(url)
    assert "Jinja2" in _clean(title)
    assert "{{7*7}}" in _clean(snippet)


def test_unwrap_ddg_passthrough_for_plain_urls():
    assert _unwrap_ddg("https://example.com/x") == "https://example.com/x"


# -------------------------------------------------------------- tool wiring

def test_new_tools_are_in_the_schema():
    names = {s["function"]["name"] for s in build_tool_schemas()}
    assert {"web_research", "encode_payload", "read_code", "list_source"} <= names


def test_tool_handlers_dispatch(tmp_path):
    from zeroday.agent import PentestAgent
    agent = PentestAgent("http://127.0.0.1:1", out_dir=str(tmp_path),
                         use_toolchain=False, enable_browser=False,
                         enable_smuggling=False, enable_race=False,
                         source_dir=str(tmp_path))
    ex = ToolExecutor(agent)
    f = tmp_path / "x.py"
    f.write_text("a\nb\nc\n")
    page = ex._tool_read_code({"path": str(f)})
    assert page["complete"] is True and page["total"] == 3
    inv = ex._tool_list_source({"path": str(tmp_path)})
    assert any(f_["rel"] == "x.py" for f_ in inv["files"])
    muts = ex._tool_encode_payload({"payload": "{{7*7}}"})
    assert len(muts["mutations"]) == 11
    assert "requires" in ex._tool_web_research({})["error"]
