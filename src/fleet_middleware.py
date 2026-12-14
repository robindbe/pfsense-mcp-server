"""FastMCP middleware that routes every tool call to one firewall of the fleet.

* ``tools/list``: adds a ``firewall`` argument to every per-firewall tool's
  input schema (required when the caller can see more than one firewall) and
  hides tools the caller may not use (mutating tools for read-only principals,
  admin-only fleet tools for non-admins).
* ``tools/call``: identifies the caller (bearer token → principal), removes
  ``firewall`` from the arguments, checks the principal may reach that
  firewall (and may write, for non-READ tools), then runs the tool with the
  target and principal held in context variables. ``get_api_client()`` and the
  guardrail audit log read them from there.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware

from . import fleet
from .guardrails import RiskLevel, classify_risk

logger = logging.getLogger(__name__)

# Fleet-level tools: they operate on the inventory, not on one firewall, so
# they get no injected ``firewall`` argument.
FLEET_TOOLS = frozenset({"list_firewalls", "fleet_health_check", "fleet_query",
                         "reload_fleet_inventory"})
ADMIN_TOOLS = frozenset({"reload_fleet_inventory"})

FIREWALL_ARG_DESCRIPTION = (
    "Id of the target firewall (from list_firewalls). Object ids are "
    "per-firewall: never reuse an id read from a different firewall."
)


def principal_from_request() -> fleet.Principal:
    """Map the HTTP bearer token to a principal; stdio is the local operator."""
    try:
        from fastmcp.server.dependencies import get_http_request
        request = get_http_request()
    except Exception:
        return fleet.LOCAL_PRINCIPAL  # stdio: no HTTP request in scope
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        # BearerAuthMiddleware already rejects this; be fail-closed anyway.
        raise ToolError("Unauthorized")
    principal = fleet.get_registry().principal_for_token(auth[7:])
    if principal is not None:
        return principal
    # Token passed BearerAuthMiddleware but is not a scoped principal token:
    # it is one of the legacy MCP_API_KEY tokens, which keep full access.
    return fleet.LEGACY_TOKEN_PRINCIPAL


def tool_visible_to(name: str, principal: fleet.Principal) -> bool:
    if name in ADMIN_TOOLS and not principal.admin:
        return False
    if principal.read_only and name not in FLEET_TOOLS and classify_risk(name) != RiskLevel.READ:
        return False
    return True


class FleetMiddleware(Middleware):
    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        if not fleet.fleet_enabled():
            return tools
        principal = principal_from_request()
        many = len(fleet.get_registry().visible(principal)) > 1
        out = []
        for tool in tools:
            if not tool_visible_to(tool.name, principal):
                continue
            if tool.name in FLEET_TOOLS:
                out.append(tool)
                continue
            params = dict(tool.parameters or {})
            props = dict(params.get("properties") or {})
            props["firewall"] = {"type": "string", "description": FIREWALL_ARG_DESCRIPTION}
            params["properties"] = props
            required = [r for r in (params.get("required") or []) if r != "firewall"]
            if many:
                required = ["firewall", *required]
            params["required"] = required
            out.append(tool.model_copy(update={"parameters": params}))
        return out

    async def on_call_tool(self, context, call_next):
        if not fleet.fleet_enabled():
            return await call_next(context)
        name = context.message.name
        principal = principal_from_request()
        p_token = fleet.current_principal.set(principal)
        try:
            if not tool_visible_to(name, principal):
                raise ToolError(
                    f"Tool '{name}' is not available to this token"
                    + (" (read-only access)." if principal.read_only else ".")
                )
            if name in FLEET_TOOLS:
                return await call_next(context)

            args = dict(context.message.arguments or {})
            requested: Optional[str] = args.pop("firewall", None)
            if requested is not None and not isinstance(requested, str):
                raise ToolError("'firewall' must be a string id")
            try:
                fw_id = fleet.resolve_target(requested)
            except fleet.FleetError as e:
                raise ToolError(str(e)) from None

            context = context.copy(
                message=context.message.model_copy(update={"arguments": args})
            )
            reg = fleet.get_registry()
            fw_token = fleet.current_firewall.set(fw_id)
            reg.acquire(fw_id)
            try:
                try:
                    reg.client(fw_id)  # surface credential/config errors cleanly
                except fleet.FleetError as e:
                    raise ToolError(str(e)) from None
                result = await call_next(context)
            finally:
                reg.release(fw_id)
                fleet.current_firewall.reset(fw_token)
            return result
        finally:
            fleet.current_principal.reset(p_token)
