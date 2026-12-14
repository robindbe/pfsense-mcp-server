"""Fleet tools: inventory, health and read-only fan-out across many firewalls.

Registered always; ``main.apply_fleet_mode()`` removes them again when the
server runs in single-firewall mode (no ``PFSENSE_INVENTORY``).
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any, Dict, List, Optional

from mcp.types import ToolAnnotations

from .. import fleet
from ..guardrails import RiskLevel, classify_risk, rate_limited
from ..server import logger, mcp


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _concurrency(requested: Optional[int]) -> int:
    cap = _int_env("MCP_FLEET_CONCURRENCY", 20)
    return max(1, min(requested or cap, cap))


def _targets(firewalls, tags, tenant, match_all_tags, max_targets) -> List[fleet.FirewallConfig]:
    if not (firewalls or tags or tenant):
        raise fleet.FleetError(
            "Select targets with firewalls (ids or globs, '*' for all you can "
            "see), tags and/or tenant."
        )
    reg = fleet.get_registry()
    selected = reg.select(fleet.active_principal(), firewalls, tags, tenant, match_all_tags)
    hard_cap = _int_env("MCP_FLEET_MAX_TARGETS", 1000)
    limit = min(max_targets or hard_cap, hard_cap)
    if len(selected) > limit:
        raise fleet.FleetError(
            f"Selection matches {len(selected)} firewalls, above max_targets={limit}. "
            "Narrow the selection or raise max_targets."
        )
    return selected


async def _fan_out(targets, fn, concurrency: int, timeout: float):
    """Run ``fn()`` once per target with that target as the active firewall."""
    reg = fleet.get_registry()
    sem = asyncio.Semaphore(concurrency)

    async def one(fw: fleet.FirewallConfig):
        async with sem:
            # Each task has its own context copy, so this doesn't leak.
            fleet.current_firewall.set(fw.id)
            reg.acquire(fw.id)
            started = time.monotonic()
            try:
                value = await asyncio.wait_for(fn(fw), timeout=timeout)
                return fw.id, True, value, None, time.monotonic() - started
            except asyncio.TimeoutError:
                return fw.id, False, None, f"timed out after {timeout:.0f}s", timeout
            except Exception as e:  # one firewall failing must not sink the rest
                return fw.id, False, None, str(e) or type(e).__name__, time.monotonic() - started
            finally:
                reg.release(fw.id)

    return await asyncio.gather(*(one(fw) for fw in targets))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def list_firewalls(
    search: Optional[str] = None,
    tenant: Optional[str] = None,
    tags: Optional[List[str]] = None,
    page: int = 1,
    page_size: int = 100,
) -> Dict:
    """List the firewalls this server manages (only those your token may use).

    Use the returned ``id`` as the ``firewall`` argument of every other tool.

    Args:
        search: Case-insensitive match on id, description or site
        tenant: Only firewalls of this tenant/customer
        tags: Only firewalls carrying at least one of these tags
        page: Page number (1-based)
        page_size: Results per page (max 500)
    """
    reg = fleet.get_registry()
    items = reg.select(fleet.active_principal(), ["*"], tags, tenant)
    if search:
        s = search.lower()
        items = [f for f in items if s in f.id.lower() or s in (f.description or "").lower()
                 or s in (f.site or "").lower()]
    page = max(1, page)
    page_size = max(1, min(page_size, 500))
    start = (page - 1) * page_size
    visible = reg.visible(fleet.active_principal())
    return {
        "success": True,
        "total": len(items),
        "page": page,
        "page_size": page_size,
        "firewalls": [f.public_view() for f in items[start:start + page_size]],
        "tenants": sorted({f.tenant for f in visible if f.tenant}),
        "tags": sorted({t for f in visible for t in f.tags}),
    }


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def fleet_health_check(
    firewalls: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
    tenant: Optional[str] = None,
    match_all_tags: bool = False,
    concurrency: Optional[int] = None,
    max_targets: Optional[int] = None,
) -> Dict:
    """Check API reachability and authentication on many firewalls in parallel.

    Args:
        firewalls: Firewall ids or globs (e.g. ["acme-*"]); ["*"] for all you can see
        tags: Firewalls with any of these tags (all of them if match_all_tags)
        tenant: Only this tenant's firewalls
        match_all_tags: Require every tag instead of any
        concurrency: Parallel checks (capped by MCP_FLEET_CONCURRENCY)
        max_targets: Refuse if the selection is larger than this
    """
    try:
        targets = _targets(firewalls, tags, tenant, match_all_tags, max_targets)
    except fleet.FleetError as e:
        return {"success": False, "error": str(e)}
    reg = fleet.get_registry()
    timeout = float(_int_env("MCP_FLEET_TASK_TIMEOUT", 60))

    async def check(fw):
        res = await reg.client(fw.id).test_connection()
        if not res.get("connected"):
            raise RuntimeError(res.get("error", "not connected"))
        return True

    rows = await _fan_out(targets, check, _concurrency(concurrency), timeout)
    down = [{"firewall": fid, "error": err} for fid, ok, _, err, _ in rows if not ok]
    return {
        "success": True,
        "checked": len(rows),
        "healthy": len(rows) - len(down),
        "unhealthy": len(down),
        "failures": down,
        "slowest": sorted(
            ({"firewall": fid, "seconds": round(dt, 2)} for fid, ok, _, _, dt in rows if ok),
            key=lambda r: -r["seconds"],
        )[:5],
    }


def _pick(value: Any, fields: Optional[List[str]]) -> Any:
    """Keep only the given (dotted) keys of a dict result."""
    if not fields or not isinstance(value, dict):
        return value
    out: Dict[str, Any] = {}
    for path in fields:
        cur: Any = value
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                cur = None
                break
        out[path] = cur
    return out


def _result_value(tool_result) -> Any:
    sc = getattr(tool_result, "structured_content", None)
    if sc is not None:
        # FastMCP wraps non-object returns as {"result": ...}
        if isinstance(sc, dict) and set(sc) == {"result"}:
            return sc["result"]
        return sc
    texts = [getattr(c, "text", "") for c in (tool_result.content or [])]
    text = "\n".join(t for t in texts if t)
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return text


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def fleet_query(
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    firewalls: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
    tenant: Optional[str] = None,
    match_all_tags: bool = False,
    fields: Optional[List[str]] = None,
    only_failures: bool = False,
    concurrency: Optional[int] = None,
    max_targets: Optional[int] = None,
    max_total_chars: int = 60000,
) -> Dict:
    """Run one read-only tool on many firewalls in parallel and collect the results.

    Only READ tools (search_*, get_*, find_*, ...) can be fanned out; changes
    must be made per firewall so each one goes through its own confirm gate.

    Args:
        tool_name: A read-only tool, e.g. "system_status" or "search_aliases"
        arguments: Arguments for that tool (without 'firewall'), same for every target
        firewalls: Firewall ids or globs (e.g. ["acme-*"]); ["*"] for all you can see
        tags: Firewalls with any of these tags (all of them if match_all_tags)
        tenant: Only this tenant's firewalls
        match_all_tags: Require every tag instead of any
        fields: Keep only these keys (dotted paths, e.g. "data.version") of each result
        only_failures: Return only the firewalls where the call failed
        concurrency: Parallel calls (capped by MCP_FLEET_CONCURRENCY)
        max_targets: Refuse if the selection is larger than this
        max_total_chars: Approximate size budget for all results together
    """
    from ..fleet_middleware import FLEET_TOOLS

    if tool_name in FLEET_TOOLS or classify_risk(tool_name) != RiskLevel.READ:
        return {"success": False,
                "error": f"'{tool_name}' is not a read-only per-firewall tool; "
                         "fleet_query only fans out READ tools."}
    try:
        tool = await mcp.get_tool(tool_name)
    except Exception:
        tool = None
    if tool is None:
        return {"success": False, "error": f"Unknown tool '{tool_name}'."}
    args = dict(arguments or {})
    args.pop("firewall", None)
    try:
        targets = _targets(firewalls, tags, tenant, match_all_tags, max_targets)
    except fleet.FleetError as e:
        return {"success": False, "error": str(e)}
    if not targets:
        return {"success": True, "targets": 0, "results": {}}

    reg = fleet.get_registry()
    timeout = float(_int_env("MCP_FLEET_TASK_TIMEOUT", 60))

    async def run(fw):
        reg.client(fw.id)  # credential/config errors become per-firewall errors
        return _result_value(await tool.run(dict(args)))

    rows = await _fan_out(targets, run, _concurrency(concurrency), timeout)

    per_fw = max(300, min(20000, max(1000, max_total_chars) // len(rows)))
    results: Dict[str, Any] = {}
    failed = 0
    truncated = 0
    for fid, ok, value, err, _ in rows:
        # Tools report most API errors as {"success": false, "error": ...}
        if ok and isinstance(value, dict) and value.get("success") is False:
            ok, err = False, str(value.get("error", "failed"))
        if not ok:
            failed += 1
            results[fid] = {"ok": False, "error": err}
            continue
        if only_failures:
            continue
        value = _pick(value, fields)
        encoded = json.dumps(value, default=str)
        if len(encoded) > per_fw:
            truncated += 1
            results[fid] = {"ok": True, "truncated": True, "result_preview": encoded[:per_fw]}
        else:
            results[fid] = {"ok": True, "result": value}
    logger.info("fleet_query %s on %d firewalls: %d failed", tool_name, len(rows), failed)
    out = {
        "success": True,
        "tool": tool_name,
        "targets": len(rows),
        "succeeded": len(rows) - failed,
        "failed": failed,
        "results": results,
    }
    if truncated:
        out["note"] = (f"{truncated} results were cut to ~{per_fw} chars. Use 'fields' "
                       "to select keys, or query fewer firewalls.")
    return out


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
@rate_limited
async def reload_fleet_inventory() -> Dict:
    """Re-read the fleet inventory file (admin tokens only).

    Picks up added/removed firewalls, changed credentials and principals
    without restarting the server.
    """
    try:
        summary = fleet.get_registry().reload()
    except fleet.FleetError as e:
        return {"success": False, "error": f"Inventory not reloaded (old one kept): {e}"}
    except Exception as e:
        return {"success": False, "error": f"Inventory not reloaded (old one kept): {e}"}
    return {"success": True, **summary}
