import json, os, sys, tempfile
os.environ.setdefault("APPDATA", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.config import AppSettings
from core.servers import ServerListClient, fallback_candidates
from core.singbox import build_singbox_config
from core.servers import ProxyCandidate

FIXTURE = json.dumps({"data": [
    {"country": {"code": "BG", "name": "Bulgaria", "cities": [
        {"code": "SOF", "name": "Bulgaria", "servers": [
            {"hostname": "sof151.m1.fastly-masque.net", "port": 2499}]}]}},
    {"country": {"code": "DE", "name": "Germany", "cities": [
        {"code": "FRA", "name": "Frankfurt", "servers": [
            {"hostname": "fra1.example.net", "port": 2499, "quarantined": True},
            {"hostname": "fra2.example.net", "port": 2499}]}]}},
    {"country": {"code": "NL", "name": "Netherlands", "cities": [
        {"code": "AMS", "name": "Amsterdam", "servers": [
            {"hostname": "ams1.example.net", "port": 2499}]}]}},
]})

def test_parse_new_serverlist_format():
    countries = ServerListClient._parse(FIXTURE)
    assert [c.code for c in countries] == ["BG", "DE", "NL"]

def test_fallback_order_and_quarantine():
    countries = ServerListClient._parse(FIXTURE)
    cands = fallback_candidates(countries, "BG", "", limit=8)
    assert [c.host for c in cands] == [
        "sof151.m1.fastly-masque.net", "fra2.example.net", "ams1.example.net"]

def test_config_ipv4_resolve_rule():
    cand = ProxyCandidate("sof151.m1.fastly-masque.net", 2499, "BG", "Bulgaria", "SOF", "Bulgaria")
    cfg = build_singbox_config(cand, AppSettings(), "tok", "secret")
    rules = cfg["route"]["rules"]
    assert {"action": "resolve", "strategy": "ipv4_only"} in rules
    assert cfg["dns"]["strategy"] == "ipv4_only"
    proxy = [o for o in cfg["outbounds"] if o["tag"] == "proxy-out"][0]
    assert "domain_strategy" not in proxy  # fatal legacy option in sing-box 1.14
    assert proxy["headers"]["Proxy-Authorization"] == "Bearer tok"

def test_sysproxy_marker_roundtrip(tmp_path=None):
    from core.sysproxy import SystemProxyController
    import tempfile, pathlib
    d = pathlib.Path(tempfile.mkdtemp())
    c = SystemProxyController(marker_file=d / "m.json")
    c._prev_enable, c._prev_server, c._prev_override = 0, None, None
    c._write_marker("127.0.0.1", 10808)
    marker = json.loads((d / "m.json").read_text())
    assert marker["proxy_server"] == "127.0.0.1:10808"
    c._clear_marker()
    assert not (d / "m.json").exists()
    # No winreg on Linux: restore_stale is a safe no-op.
    assert c.restore_stale() is False
