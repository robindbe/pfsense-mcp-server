"""Fleet (multi-firewall, multi-tenant) mode.

Each fake firewall is told apart by its API key (``key-<id>``), so the tests
can see exactly which firewall every request was sent to.
"""

import hashlib
import json
from unittest.mock import patch

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import src.main  # noqa: F401  registers every tool
from src import fleet
from src import fleet_middleware as fm
from src.client import EnhancedPfSenseAPIClient
from src.server import mcp

TOKENS = {
    "noc": "noc-token-0123456789abcdef",
    "acme": "acme-token-0123456789abcdef",
    "globex-ro": "globex-ro-token-0123456789abcdef",
}


def _sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


INVENTORY = {
    "defaults": {
        "auth_method": "api_key",
        "api_key_env": "PF_KEY_{ID}",
        "verify_ssl": False,
        "version": "CE_2_8_1",
    },
    "firewalls": [
        {"id": "acme-hq", "url": "https://198.51.100.1", "tenant": "acme", "tags": ["hq"]},
        {"id": "acme-branch-1", "url": "https://198.51.100.2", "tenant": "acme", "tags": ["branch"]},
        {"id": "globex-dc", "url": "https://198.51.100.3", "tenant": "globex", "tags": ["dc"]},
    ],
    "principals": [
        {"name": "noc", "token_sha256": _sha(TOKENS["noc"]), "firewalls": ["*"], "admin": True},
        {"name": "acme", "token_sha256": _sha(TOKENS["acme"]), "tenants": ["acme"]},
        {"name": "globex-ro", "token_sha256": _sha(TOKENS["globex-ro"]),
         "tenants": ["globex"], "read_only": True},
    ],
}

calls = []


async def _fake_request(self, method, endpoint, *args, **kwargs):
    fw = self.api_key.removeprefix("key-")
    calls.append({"fw": fw, "method": method, "endpoint": endpoint, "data": kwargs.get("data")})
    if endpoint == "/status/system":
        return {"code": 200, "status": "ok", "data": {"hostname": fw, "cpu_usage": 3}}
    if endpoint.startswith("/firewall/alias") and method == "GET":
        return {"code": 200, "data": [{"id": 0, "name": f"{fw.replace('-', '_')}_hosts",
                                       "type": "host", "address": ["10.0.0.1"], "descr": ""}]}
    if method == "POST":
        return {"code": 200, "data": {"id": 1, **(kwargs.get("data") or {})}}
    return {"code": 200, "data": []}


@pytest.fixture
def fleet_env(tmp_path, monkeypatch):
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps(INVENTORY))
    monkeypatch.setenv("PFSENSE_INVENTORY", str(inv))
    for fid in ("acme-hq", "acme-branch-1", "globex-dc"):
        monkeypatch.setenv(f"PF_KEY_{fid.upper().replace('-', '_')}", f"key-{fid}")
    fleet.reset_registry()
    fleet.get_registry()  # loaded at startup, as main.apply_fleet_mode() does
    mw = fm.FleetMiddleware()
    mcp.add_middleware(mw)
    calls.clear()
    with patch.object(EnhancedPfSenseAPIClient, "_make_request", _fake_request):
        yield inv
    mcp.middleware.remove(mw)
    fleet.reset_registry()


def as_principal(name):
    p = next(p for p in fleet.get_registry().principals if p.name == name)
    return patch.object(fm, "principal_from_request", lambda: p)


@pytest.mark.asyncio
async def test_firewall_argument_is_injected_and_required(fleet_env):
    async with Client(mcp) as c:
        tools = {t.name: t for t in await c.list_tools()}
    schema = tools["search_aliases"].inputSchema
    assert "firewall" in schema["properties"]
    assert schema["required"][0] == "firewall"
    assert "firewall" not in tools["list_firewalls"].inputSchema.get("properties", {})


@pytest.mark.asyncio
async def test_calls_are_routed_to_the_named_firewall(fleet_env):
    async with Client(mcp) as c:
        r1 = await c.call_tool("search_aliases", {"firewall": "acme-hq"})
        r2 = await c.call_tool("search_aliases", {"firewall": "globex-dc"})
    assert r1.data["aliases"][0]["name"] == "acme_hq_hosts"
    assert r2.data["aliases"][0]["name"] == "globex_dc_hosts"
    assert [c["fw"] for c in calls] == ["acme-hq", "globex-dc"]


@pytest.mark.asyncio
async def test_missing_or_unknown_firewall_is_refused(fleet_env):
    async with Client(mcp) as c:
        with pytest.raises(ToolError, match="pass the 'firewall' argument"):
            await c.call_tool("search_aliases", {})
        with pytest.raises(ToolError, match="Unknown firewall 'nope'"):
            await c.call_tool("search_aliases", {"firewall": "nope"})
    assert calls == []


@pytest.mark.asyncio
async def test_tenant_token_cannot_reach_other_tenant(fleet_env):
    with as_principal("acme"):
        async with Client(mcp) as c:
            listed = await c.call_tool("list_firewalls", {})
            ids = [f["id"] for f in listed.data["firewalls"]]
            assert ids == ["acme-hq", "acme-branch-1"]
            assert listed.data["tenants"] == ["acme"]
            # Same message as a non-existent id: no hint the firewall exists.
            with pytest.raises(ToolError, match="Unknown firewall 'globex-dc'"):
                await c.call_tool("search_aliases", {"firewall": "globex-dc"})
    assert all(c["fw"] != "globex-dc" for c in calls)


@pytest.mark.asyncio
async def test_read_only_token_sees_and_runs_only_read_tools(fleet_env):
    with as_principal("globex-ro"):
        async with Client(mcp) as c:
            names = {t.name for t in await c.list_tools()}
            assert "search_aliases" in names
            assert "create_alias" not in names and "delete_alias" not in names
            assert "reload_fleet_inventory" not in names
            with pytest.raises(ToolError, match="read-only"):
                await c.call_tool("create_alias", {
                    "firewall": "globex-dc", "name": "x", "alias_type": "host",
                    "addresses": ["10.0.0.9"]})
            # Only one firewall visible -> 'firewall' may be omitted.
            r = await c.call_tool("search_aliases", {})
            assert r.data["aliases"][0]["name"] == "globex_dc_hosts"
    assert not any(c["method"] == "POST" for c in calls)


@pytest.mark.asyncio
async def test_writes_go_to_the_right_firewall_and_are_audited(fleet_env, tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.guardrails._AUDIT_LOG_PATH", str(log))
    with as_principal("acme"):
        async with Client(mcp) as c:
            r = await c.call_tool("create_alias", {
                "firewall": "acme-branch-1", "name": "blocklist", "alias_type": "host",
                "addresses": ["203.0.113.5"]})
    assert r.data["success"] is True
    posts = [c for c in calls if c["method"] == "POST"]
    assert [p["fw"] for p in posts] == ["acme-branch-1"]
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert entries and all(e["firewall"] == "acme-branch-1" for e in entries)
    assert all(e["principal"] == "acme" for e in entries)


@pytest.mark.asyncio
async def test_rate_limits_are_per_firewall(fleet_env, monkeypatch):
    from src import guardrails
    monkeypatch.setattr(guardrails._create_limiter, "max_ops", 1)
    args = {"name": "a1", "alias_type": "host", "addresses": ["203.0.113.5"]}
    async with Client(mcp) as c:
        ok1 = await c.call_tool("create_alias", {**args, "firewall": "acme-hq"})
        blocked = await c.call_tool("create_alias", {**args, "firewall": "acme-hq"})
        ok2 = await c.call_tool("create_alias", {**args, "firewall": "globex-dc"})
    assert ok1.data["success"] and ok2.data["success"]
    assert "Rate limit" in blocked.data["error"]


@pytest.mark.asyncio
async def test_fleet_query_fans_out_within_scope(fleet_env):
    with as_principal("acme"):
        async with Client(mcp) as c:
            r = await c.call_tool("fleet_query", {
                "tool_name": "system_status", "firewalls": ["*"],
                "fields": ["data.hostname"]})
    d = r.data
    assert d["targets"] == 2 and d["failed"] == 0
    assert {k: v["result"]["data.hostname"] for k, v in d["results"].items()} == {
        "acme-hq": "acme-hq", "acme-branch-1": "acme-branch-1"}


@pytest.mark.asyncio
async def test_fleet_query_refuses_mutating_tools_and_empty_selection(fleet_env):
    async with Client(mcp) as c:
        r = await c.call_tool("fleet_query", {"tool_name": "delete_alias", "firewalls": ["*"]})
        assert r.data["success"] is False and "read-only" in r.data["error"]
        r = await c.call_tool("fleet_query", {"tool_name": "system_status"})
        assert r.data["success"] is False and "Select targets" in r.data["error"]
        r = await c.call_tool("fleet_query", {"tool_name": "system_status",
                                              "firewalls": ["*"], "max_targets": 2})
        assert r.data["success"] is False and "matches 3 firewalls" in r.data["error"]
    assert calls == []


@pytest.mark.asyncio
async def test_fleet_query_reports_per_firewall_failures(fleet_env, monkeypatch):
    monkeypatch.delenv("PF_KEY_GLOBEX_DC")
    async with Client(mcp) as c:
        r = await c.call_tool("fleet_query", {"tool_name": "system_status",
                                              "firewalls": ["*"], "only_failures": True})
    d = r.data
    assert d["targets"] == 3 and d["failed"] == 1
    assert list(d["results"]) == ["globex-dc"]
    assert "PF_KEY_GLOBEX_DC" in d["results"]["globex-dc"]["error"]


@pytest.mark.asyncio
async def test_health_check(fleet_env):
    async with Client(mcp) as c:
        r = await c.call_tool("fleet_health_check", {"tags": ["hq", "dc"]})
    assert r.data["checked"] == 2 and r.data["healthy"] == 2


def test_lru_keeps_open_clients_bounded(fleet_env):
    reg = fleet.get_registry()
    reg.max_open_clients = 2
    for fid in ("acme-hq", "acme-branch-1", "globex-dc"):
        reg.client(fid)
    assert reg.open_client_count() == 2
    assert "acme-hq" not in reg._clients  # least recently used went first


def test_in_use_client_is_never_evicted(fleet_env):
    reg = fleet.get_registry()
    reg.max_open_clients = 1
    reg.client("acme-hq")
    reg.acquire("acme-hq")
    reg.client("globex-dc")
    assert "acme-hq" in reg._clients
    reg.release("acme-hq")
    assert reg.open_client_count() == 1


@pytest.mark.asyncio
async def test_reload_adds_firewalls_and_keeps_old_inventory_on_error(fleet_env, monkeypatch):
    data = json.loads(fleet_env.read_text())
    data["firewalls"].append({"id": "initech-1", "url": "https://198.51.100.9",
                              "tenant": "initech"})
    fleet_env.write_text(json.dumps(data))
    monkeypatch.setenv("PF_KEY_INITECH_1", "key-initech-1")
    async with Client(mcp) as c:
        r = await c.call_tool("reload_fleet_inventory", {})
        assert r.data["added"] == ["initech-1"]
        fleet_env.write_text("{ not json")
        r = await c.call_tool("reload_fleet_inventory", {})
        assert r.data["success"] is False
        listed = await c.call_tool("list_firewalls", {})
    assert listed.data["total"] == 4


def test_inventory_validation_errors():
    with pytest.raises(fleet.FleetError, match="duplicate"):
        fleet.parse_inventory({"firewalls": [{"id": "a", "url": "https://x"},
                                             {"id": "a", "url": "https://y"}]})
    with pytest.raises(fleet.FleetError, match="unknown keys"):
        fleet.parse_inventory({"firewalls": [{"id": "a", "url": "https://x", "apikey": "s"}]})
    with pytest.raises(fleet.FleetError, match="token_sha256"):
        fleet.parse_inventory({"firewalls": [{"id": "a", "url": "https://x"}],
                               "principals": [{"name": "p", "token_sha256": "short"}]})


def test_public_view_never_contains_secrets(fleet_env):
    for fw in fleet.get_registry().firewalls.values():
        view = json.dumps(fw.public_view())
        assert "key-" not in view and "api_key" not in view


def test_basic_auth_firewall_ignores_inherited_api_key_file(monkeypatch):
    fws, _ = fleet.parse_inventory({
        "defaults": {"api_key_file": "/nonexistent/{id}", "verify_ssl": False},
        "firewalls": [{"id": "b1", "url": "https://192.0.2.9", "auth_method": "basic",
                       "username": "u", "password_env": "B1_PW"}],
    })
    monkeypatch.setenv("B1_PW", "pw")
    client = fleet.build_client(fws["b1"])
    assert client.password == "pw" and client.api_key is None


def test_unquoted_numeric_digest_gets_a_clear_error():
    with pytest.raises(fleet.FleetError, match="quote token_sha256"):
        fleet.parse_inventory({"firewalls": [{"id": "a", "url": "https://x"}],
                               "principals": [{"name": "p", "token_sha256": 123}]})


@pytest.mark.parametrize("version", ["PLUS_26_07_1", "PLUS_26_07_2", "CE_2_9_1", "CE_2_9_2"])
def test_point_release_versions_are_accepted(version):
    fws, _ = fleet.parse_inventory({"defaults": {"version": version},
                                    "firewalls": [{"id": "a", "url": "https://192.0.2.1"}]})
    assert fws["a"].version == version
