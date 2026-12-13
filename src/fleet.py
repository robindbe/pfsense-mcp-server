"""Multi-firewall (fleet) support.

One MCP server process can manage many pfSense firewalls. The pieces:

* **Inventory** — a YAML or JSON file (``PFSENSE_INVENTORY``) listing every
  firewall: id, URL, credentials (by reference: env var or file, never required
  inline), TLS settings, tenant and tags. A ``defaults`` block is merged into
  every entry, and ``{id}`` / ``{ID}`` placeholders let one line describe the
  credential location for hundreds of firewalls.
* **Registry** — builds API clients lazily, on first use, and keeps at most
  ``MCP_MAX_OPEN_CLIENTS`` of them open (least-recently-used idle clients are
  closed), so 300 firewalls do not mean 300 connection pools.
* **Principals** — bearer tokens mapped to a scope (firewall ids / globs, tags,
  tenants) and a read-only flag. This is what makes the server safe to share
  between customers (MSP) or teams: a token only ever sees and touches the
  firewalls in its scope.
* **Routing** — the active firewall and principal for a tool call live in
  context variables, set by :class:`FleetMiddleware`. ``get_api_client()``
  reads them, so none of the 330+ tool functions needed to change.

Without ``PFSENSE_INVENTORY`` the server runs in the original single-firewall
mode (``PFSENSE_URL`` etc.) and behaves exactly as before.
"""

from __future__ import annotations

import asyncio
import contextvars
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .client import EnhancedPfSenseAPIClient
from .models import AuthMethod, PfSenseVersion

logger = logging.getLogger(__name__)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")

# Per-call routing state (set by FleetMiddleware / fleet fan-out tasks).
current_firewall: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "pfsense_current_firewall", default=None
)
current_principal: contextvars.ContextVar[Optional["Principal"]] = contextvars.ContextVar(
    "pfsense_current_principal", default=None
)


class FleetError(Exception):
    """Inventory, routing or authorization problem (message is user-safe)."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class FirewallConfig:
    id: str
    url: str
    auth_method: str = "api_key"
    api_key: Optional[str] = None
    api_key_env: Optional[str] = None
    api_key_file: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    password_env: Optional[str] = None
    password_file: Optional[str] = None
    verify_ssl: bool = True
    ca_file: Optional[str] = None
    version: str = "CE_2_8_1"
    timeout: int = 30
    enable_hateoas: bool = False
    tenant: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    description: str = ""
    site: Optional[str] = None

    def public_view(self) -> Dict[str, Any]:
        """Inventory entry without any credential material."""
        return {
            "id": self.id,
            "tenant": self.tenant,
            "tags": list(self.tags),
            "site": self.site,
            "description": self.description,
            "url": self.url,
            "version": self.version,
        }


@dataclass
class Principal:
    """A caller identity and the slice of the fleet it may use."""
    name: str
    token_sha256: Optional[str] = None
    firewalls: List[str] = field(default_factory=list)  # ids or globs ("acme-*", "*")
    tags: List[str] = field(default_factory=list)
    tenants: List[str] = field(default_factory=list)
    read_only: bool = False
    admin: bool = False  # may reload the inventory

    def can_access(self, fw: FirewallConfig) -> bool:
        if any(fnmatch.fnmatchcase(fw.id, pat) for pat in self.firewalls):
            return True
        if self.tenants and fw.tenant and fw.tenant in self.tenants:
            return True
        if self.tags and set(self.tags) & set(fw.tags):
            return True
        return False


# Full-access identity used for stdio (the local operator) and for legacy
# MCP_API_KEY tokens, which predate scoping and so keep their old meaning.
LOCAL_PRINCIPAL = Principal(name="local", firewalls=["*"], admin=True)
LEGACY_TOKEN_PRINCIPAL = Principal(name="mcp-api-key", firewalls=["*"], admin=True)


# ---------------------------------------------------------------------------
# Inventory loading
# ---------------------------------------------------------------------------

_FW_FIELDS = set(FirewallConfig.__dataclass_fields__)
_PRINCIPAL_FIELDS = set(Principal.__dataclass_fields__) | {"token_env"}


def _id_upper(fw_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", fw_id).upper()


def _render(value: Any, fw_id: str) -> Any:
    """Expand ${ENV} and {id}/{ID} placeholders in string values."""
    if isinstance(value, str):
        value = os.path.expandvars(value)
        return value.replace("{id}", fw_id).replace("{ID}", _id_upper(fw_id))
    if isinstance(value, list):
        return [_render(v, fw_id) for v in value]
    return value


def _as_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on"}:
        return True
    if isinstance(value, str) and value.strip().lower() in {"0", "false", "no", "off"}:
        return False
    raise FleetError(f"{name}: expected a boolean, got {value!r}")


def _read_structured(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover - dependency declared
            raise FleetError(
                "PyYAML is required for a YAML inventory (pip install pyyaml), "
                "or use a .json inventory."
            ) from e
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise FleetError(f"{path}: top level must be a mapping")
    return data


def parse_inventory(data: Dict[str, Any], source: str = "inventory") -> tuple[
    "OrderedDict[str, FirewallConfig]", List[Principal]
]:
    defaults = data.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise FleetError(f"{source}: 'defaults' must be a mapping")
    unknown = set(defaults) - _FW_FIELDS
    if unknown:
        raise FleetError(f"{source}: unknown keys in defaults: {sorted(unknown)}")

    entries = data.get("firewalls")
    if not isinstance(entries, list) or not entries:
        raise FleetError(f"{source}: 'firewalls' must be a non-empty list")

    firewalls: "OrderedDict[str, FirewallConfig]" = OrderedDict()
    for i, raw in enumerate(entries):
        if not isinstance(raw, dict):
            raise FleetError(f"{source}: firewalls[{i}] must be a mapping")
        fw_id = str(raw.get("id", "")).strip()
        if not _ID_RE.match(fw_id):
            raise FleetError(
                f"{source}: firewalls[{i}] has invalid id {fw_id!r} "
                "(letters, digits, '.', '_', '-'; max 63 chars)"
            )
        if fw_id in firewalls:
            raise FleetError(f"{source}: duplicate firewall id {fw_id!r}")
        unknown = set(raw) - _FW_FIELDS
        if unknown:
            raise FleetError(f"{source}: firewall {fw_id!r} has unknown keys {sorted(unknown)}")
        merged = {**defaults, **raw}
        merged = {k: _render(v, fw_id) for k, v in merged.items()}
        merged["id"] = fw_id
        if not merged.get("url"):
            raise FleetError(f"{source}: firewall {fw_id!r} has no url")
        for b in ("verify_ssl", "enable_hateoas"):
            if b in merged:
                merged[b] = _as_bool(merged[b], f"{fw_id}.{b}")
        if "timeout" in merged:
            merged["timeout"] = int(merged["timeout"])
        tags = merged.get("tags") or []
        merged["tags"] = [str(t) for t in (tags if isinstance(tags, list) else [tags])]
        if merged.get("version") and merged["version"] not in PfSenseVersion.__members__:
            raise FleetError(
                f"{source}: firewall {fw_id!r} has unknown version {merged['version']!r}"
            )
        if str(merged.get("auth_method", "api_key")).lower() not in {"api_key", "basic", "jwt"}:
            raise FleetError(f"{source}: firewall {fw_id!r} has unknown auth_method")
        firewalls[fw_id] = FirewallConfig(**merged)

    principals: List[Principal] = []
    seen = set()
    for i, raw in enumerate(data.get("principals") or []):
        if not isinstance(raw, dict) or not raw.get("name"):
            raise FleetError(f"{source}: principals[{i}] needs a name")
        unknown = set(raw) - _PRINCIPAL_FIELDS
        if unknown:
            raise FleetError(f"{source}: principal {raw['name']!r} has unknown keys {sorted(unknown)}")
        raw = dict(raw)
        token_env = raw.pop("token_env", None)
        if token_env:
            token = os.getenv(token_env, "")
            if not token:
                raise FleetError(f"{source}: principal {raw['name']!r}: env {token_env} is empty")
            raw["token_sha256"] = hashlib.sha256(token.encode()).hexdigest()
        if raw.get("token_sha256") is not None and not isinstance(raw["token_sha256"], str):
            raise FleetError(
                f"{source}: principal {raw['name']!r}: quote token_sha256 in YAML "
                "(an unquoted digest can be read as a number)"
            )
        digest = str(raw.get("token_sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise FleetError(
                f"{source}: principal {raw['name']!r} needs token_sha256 (64 hex chars) "
                "or token_env"
            )
        if digest in seen:
            raise FleetError(f"{source}: two principals share the same token")
        seen.add(digest)
        raw["token_sha256"] = digest
        for k in ("firewalls", "tags", "tenants"):
            v = raw.get(k) or []
            raw[k] = [str(x) for x in (v if isinstance(v, list) else [v])]
        for b in ("read_only", "admin"):
            if b in raw:
                raw[b] = _as_bool(raw[b], f"{raw['name']}.{b}")
        p = Principal(**raw)
        if not (p.firewalls or p.tags or p.tenants):
            logger.warning("Principal %r has an empty scope and can reach no firewall", p.name)
        principals.append(p)
    return firewalls, principals


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def _resolve_secret(direct: Optional[str], env: Optional[str], path: Optional[str],
                    what: str, fw_id: str) -> Optional[str]:
    if env:
        val = os.getenv(env)
        if not val:
            raise FleetError(f"Firewall {fw_id!r}: {what} env var {env} is not set")
        return val.strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as e:
            raise FleetError(f"Firewall {fw_id!r}: cannot read {what} file: {e.strerror}") from None
    return direct.strip() if direct else None


def build_client(cfg: FirewallConfig) -> EnhancedPfSenseAPIClient:
    method = {"basic": AuthMethod.BASIC, "jwt": AuthMethod.JWT}.get(
        cfg.auth_method.lower(), AuthMethod.API_KEY
    )
    # Resolve only the credential this auth method uses: a basic-auth firewall
    # must not fail on an api_key_file it inherited from defaults.
    api_key = password = None
    if method == AuthMethod.API_KEY:
        api_key = _resolve_secret(cfg.api_key, cfg.api_key_env, cfg.api_key_file, "api key", cfg.id)
    else:
        password = _resolve_secret(cfg.password, cfg.password_env, cfg.password_file,
                                   "password", cfg.id)
    if method == AuthMethod.API_KEY and not api_key:
        raise FleetError(f"Firewall {cfg.id!r}: no API key configured")
    if method != AuthMethod.API_KEY and not (cfg.username and password):
        raise FleetError(f"Firewall {cfg.id!r}: username/password required for {cfg.auth_method}")
    return EnhancedPfSenseAPIClient(
        host=cfg.url,
        auth_method=method,
        username=cfg.username,
        password=password,
        api_key=api_key,
        verify_ssl=cfg.verify_ssl,
        ca_file=cfg.ca_file,
        timeout=cfg.timeout,
        version=PfSenseVersion.__members__[cfg.version],
        enable_hateoas=cfg.enable_hateoas,
    )


class FleetRegistry:
    def __init__(self, path: Path, max_open_clients: int = 64):
        self.path = path
        self.max_open_clients = max(1, max_open_clients)
        self.firewalls: "OrderedDict[str, FirewallConfig]" = OrderedDict()
        self.principals: List[Principal] = []
        self._by_token: Dict[str, Principal] = {}
        self._clients: "OrderedDict[str, EnhancedPfSenseAPIClient]" = OrderedDict()
        self._in_use: Dict[str, int] = {}
        self.loaded_at: float = 0.0
        self.reload()

    # -- inventory -------------------------------------------------------
    def reload(self) -> Dict[str, Any]:
        firewalls, principals = parse_inventory(_read_structured(self.path), str(self.path))
        old = self.firewalls
        self.firewalls = firewalls
        self.principals = principals
        self._by_token = {p.token_sha256: p for p in principals if p.token_sha256}
        # Drop clients whose definition changed or disappeared.
        stale = [fid for fid in self._clients if old.get(fid) != firewalls.get(fid)]
        for fid in stale:
            self._discard(fid)
        self.loaded_at = time.time()
        logger.info(
            "Fleet inventory loaded from %s: %d firewalls, %d principals",
            self.path, len(firewalls), len(principals),
        )
        return {
            "firewalls": len(firewalls),
            "principals": len(principals),
            "added": sorted(set(firewalls) - set(old)),
            "removed": sorted(set(old) - set(firewalls)),
            "clients_dropped": stale,
        }

    @property
    def token_hashes(self) -> frozenset:
        return frozenset(self._by_token)

    def principal_for_token(self, token: str) -> Optional[Principal]:
        digest = hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()
        for known, principal in self._by_token.items():
            if hmac.compare_digest(digest, known):
                return principal
        return None

    def get(self, fw_id: str) -> FirewallConfig:
        try:
            return self.firewalls[fw_id]
        except KeyError:
            raise FleetError(
                f"Unknown firewall {fw_id!r}. Call list_firewalls to see valid ids."
            ) from None

    def visible(self, principal: Optional[Principal]) -> List[FirewallConfig]:
        p = principal or LOCAL_PRINCIPAL
        return [fw for fw in self.firewalls.values() if p.can_access(fw)]

    def select(
        self,
        principal: Optional[Principal],
        firewalls: Optional[Iterable[str]] = None,
        tags: Optional[Iterable[str]] = None,
        tenant: Optional[str] = None,
        match_all_tags: bool = False,
    ) -> List[FirewallConfig]:
        """Firewalls visible to ``principal`` that match every given filter."""
        pats = [p for p in (firewalls or []) if p]
        tagset = set(tags or [])
        out = []
        for fw in self.visible(principal):
            if pats and not any(fnmatch.fnmatchcase(fw.id, p) for p in pats):
                continue
            if tenant and fw.tenant != tenant:
                continue
            if tagset:
                have = set(fw.tags)
                if match_all_tags and not tagset <= have:
                    continue
                if not match_all_tags and not tagset & have:
                    continue
            out.append(fw)
        return out

    def authorize(self, principal: Optional[Principal], fw_id: str) -> FirewallConfig:
        fw = self.firewalls.get(fw_id)
        p = principal or LOCAL_PRINCIPAL
        # Same message for "unknown" and "not yours": don't leak other tenants' ids.
        if fw is None or not p.can_access(fw):
            raise FleetError(
                f"Unknown firewall {fw_id!r}. Call list_firewalls to see valid ids."
            )
        return fw

    # -- clients ---------------------------------------------------------
    def client(self, fw_id: str) -> EnhancedPfSenseAPIClient:
        cfg = self.get(fw_id)
        cl = self._clients.get(fw_id)
        if cl is None:
            cl = build_client(cfg)
            self._clients[fw_id] = cl
            logger.info("Opened API client for firewall %s (%s)", fw_id, cfg.url)
            self._evict()
        else:
            self._clients.move_to_end(fw_id)
        return cl

    def acquire(self, fw_id: str) -> None:
        self._in_use[fw_id] = self._in_use.get(fw_id, 0) + 1

    def release(self, fw_id: str) -> None:
        n = self._in_use.get(fw_id, 0) - 1
        if n <= 0:
            self._in_use.pop(fw_id, None)
        else:
            self._in_use[fw_id] = n
        self._evict()

    def _evict(self) -> None:
        if len(self._clients) <= self.max_open_clients:
            return
        for fid in list(self._clients):
            if len(self._clients) <= self.max_open_clients:
                break
            if self._in_use.get(fid):
                continue  # never close a client mid-request
            self._discard(fid)

    def _discard(self, fw_id: str) -> None:
        cl = self._clients.pop(fw_id, None)
        if cl is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is not None and cl.client is not None and cl._client_loop is loop:
            loop.create_task(cl.close())
        else:
            cl.reset()
        logger.debug("Closed API client for firewall %s", fw_id)

    def open_client_count(self) -> int:
        return len(self._clients)

    async def close_all(self) -> None:
        for fid in list(self._clients):
            cl = self._clients.pop(fid)
            try:
                await cl.close()
            except Exception:  # pragma: no cover - best effort
                cl.reset()


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_registry: Optional[FleetRegistry] = None


def fleet_enabled() -> bool:
    return bool((os.getenv("PFSENSE_INVENTORY") or "").strip())


def get_registry() -> FleetRegistry:
    global _registry
    if _registry is None:
        path = (os.getenv("PFSENSE_INVENTORY") or "").strip()
        if not path:
            raise FleetError("PFSENSE_INVENTORY is not set (single-firewall mode)")
        try:
            max_open = int(os.getenv("MCP_MAX_OPEN_CLIENTS", "64"))
        except ValueError:
            max_open = 64
        _registry = FleetRegistry(Path(path), max_open_clients=max_open)
    return _registry


def reset_registry() -> None:
    global _registry
    _registry = None


def active_principal() -> Principal:
    return current_principal.get() or LOCAL_PRINCIPAL


def default_firewall_id(principal: Optional[Principal] = None) -> Optional[str]:
    """The firewall to use when a call names none: the only visible one, if any."""
    visible = get_registry().visible(principal)
    return visible[0].id if len(visible) == 1 else None


def resolve_target(fw_id: Optional[str]) -> str:
    """Pick and authorize the firewall for a call (fleet mode only)."""
    reg = get_registry()
    principal = active_principal()
    if not fw_id:
        fw_id = default_firewall_id(principal)
        if not fw_id:
            raise FleetError(
                "This server manages several firewalls: pass the 'firewall' "
                "argument (see list_firewalls)."
            )
    return reg.authorize(principal, fw_id).id
