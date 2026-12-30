"""White-box campaign: the miner extracts routes, hidden paths, secrets and
sinks from a source tree — deterministically, file:line-labeled."""

from pathlib import Path

from zeroday.whitebox import SourceMiner


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "shop.js").write_text(
        "app.get('/rest/products', h);\n"
        "app.post('/api/Checkout', h);\n"
        "const u = '/this/page/is/hidden/behind/an/incredibly/high/paywall/x';\n"
        "pug.compile(req.body.template);\n"
        "const privateKey = 'ICwgfBHhH2AhkmBHKA4asDyhXaAbBF7R02FiKDPB1VwE2qxVLEWMjOVmNQUeIBZrUkkBv0HZEBf0iMVLhPNaPs8YSJyOKD1p2VuNuQ==';\n"
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "junk.js").write_text("app.get('/skipped', h);\n")
    return tmp_path


def test_miner_extracts_routes_hidden_sinks_secrets(tmp_path):
    root = _tree(tmp_path)
    mined = SourceMiner(str(root)).mine()
    methods = {m for m, _ in mined["routes"]}
    paths = {p for _, p in mined["routes"]}
    assert "GET" in methods and "POST" in methods
    assert "/rest/products" in paths and "/api/Checkout" in paths
    assert any("paywall" in p for p in mined["hidden_paths"])
    assert any(s["kind"] == "ssti" for s in mined["sinks"])
    assert any(s["kind"] == "b64-key" for s in mined["secrets"])
    # skipped dirs stay skipped
    assert not any("/skipped" in p for _, p in mined["routes"])


def test_miner_empty_tree_is_empty(tmp_path):
    mined = SourceMiner(str(tmp_path)).mine()
    assert mined["routes"] == [] and mined["secrets"] == []
    assert mined["files_read"] == 0
