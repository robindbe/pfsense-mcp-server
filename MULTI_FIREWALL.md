# Multi-firewall (fleet) mode

One server process can manage hundreds of pfSense firewalls and serve several
customers or teams, each seeing only their own firewalls.

```
MCP clients ──Bearer token──▶  pfSense MCP server  ──▶  acme-hq        (tenant acme)
  noc (all, admin)             • FleetMiddleware        acme-branch-01 (tenant acme)
  acme-helpdesk (acme, RO)     • lazy LRU clients       globex-dc      (tenant globex)
  branch-automation (tag)      • per-firewall limits    … 300 more
```

Without `PFSENSE_INVENTORY` nothing changes: the server runs in the original
single-firewall mode from `PFSENSE_URL` and friends.

## Turning it on

1. Write an inventory (start from `fleet-inventory.example.yaml`):

   ```yaml
   defaults:
     api_key_file: /run/secrets/pfsense/{id}
     ca_file: /etc/pfsense-mcp/fleet-ca.pem
   firewalls:
     - {id: acme-hq,        url: https://10.10.0.1, tenant: acme,   tags: [hq]}
     - {id: acme-branch-01, url: https://10.10.1.1, tenant: acme,   tags: [branch]}
     - {id: globex-dc,      url: https://10.20.0.1, tenant: globex, tags: [dc]}
   ```

   For 300 firewalls, generate this file from your CMDB/NetBox/spreadsheet;
   `{id}` / `{ID}` placeholders in `defaults` mean the credential location does
   not have to be repeated per firewall.

2. Set `PFSENSE_INVENTORY=/path/to/inventory.yaml` and start the server as
   usual. A malformed inventory (duplicate ids, unknown keys, bad versions) is
   a startup error. Missing credentials are reported per firewall on first use,
   so one bad secret does not take the whole fleet down.

3. For HTTP, create a scoped token per caller:

   ```bash
   python scripts/generate_token.py --name acme-helpdesk
   ```

   Hand the token to the client; put the printed `token_sha256` (quoted) and a
   scope into `principals`. `MCP_API_KEY` becomes optional; if you keep it,
   those tokens have full access to everything.

## How calls are routed

Every per-firewall tool gets an extra `firewall` argument (required when the
caller can see more than one firewall). The model is told to call
`list_firewalls` first and to pass the id explicitly. Object ids are
per-firewall, so an id read on one box is never valid on another.

Unknown ids and out-of-scope ids return the same error, so a tenant token cannot
probe for other tenants' firewalls. Read-only principals don't see mutating
tools at all, and calls to them are refused.

## Fleet tools

| Tool | What it does |
|---|---|
| `list_firewalls` | Inventory visible to the caller (no credentials), filter by tenant/tags/search |
| `fleet_health_check` | Parallel reachability + auth check, summary of failures and slowest boxes |
| `fleet_query` | Run any **read** tool on many firewalls in parallel; `fields` trims each result, output is size-capped |
| `reload_fleet_inventory` | Re-read the inventory without a restart (admin principals only); a bad file keeps the old one |

Example prompts:

- "Which acme firewalls have 203.0.113.7 in an alias?" → `fleet_query(search_aliases, {containing_ip: ...}, tenant=acme, fields=[count, aliases])`
- "Are all branch firewalls reachable?" → `fleet_health_check(tags=[branch])`
- "What pfSense version is every firewall running?" → `fleet_query(system_status, firewalls=["*"], fields=[...])`

`fleet_query` deliberately refuses mutating tools: each change goes to one
firewall through its own confirm gate, rate limit and rollback capture.

## Scaling and safety knobs

| Variable | Default | Meaning |
|---|---|---|
| `PFSENSE_INVENTORY` | — | Inventory path; enables fleet mode |
| `MCP_MAX_OPEN_CLIENTS` | 64 | Open API clients kept; least-recently-used idle ones are closed (never one mid-request) |
| `MCP_FLEET_CONCURRENCY` | 20 | Upper bound for parallel calls in fleet tools |
| `MCP_FLEET_TASK_TIMEOUT` | 60 | Seconds per firewall in fleet tools before it is reported as timed out |
| `MCP_FLEET_MAX_TARGETS` | 1000 | Hard cap on firewalls per fleet call |
| `MCP_FLEET_RATE_LIMIT_WRITES` | 120 | Mutating calls per 60s across the whole fleet |

The existing `MCP_RATE_LIMIT_*` limits now apply **per firewall**. Audit log
lines carry `firewall` and `principal`; `get_rollback_history` entries carry
the firewall.

## Measured

Against a simulated 300-firewall fleet (50 ms API latency, one hung firewall),
`fleet_query(system_status, firewalls=["*"])` returned 299 results plus one
timeout in ~12.5 s; that time is the hung box's timeout, the rest finish in
under a second at concurrency 20. Every result came back from the right
firewall, and a read-only tenant token saw 134 of the 336 tools and only its
tenant's 50 firewalls.

## Limits / next steps

- The 332-tool schema is large for an LLM context. With many firewalls,
  consider `MCP_READ_ONLY` or `MCP_ALLOWED_TOOLS`, or a separate server
  instance per role.
- Fleet-wide *writes* (e.g. add an IP to a blocklist alias on 300 boxes) are
  intentionally not exposed yet; a safe design needs a plan/apply step with
  per-firewall results and a stop-on-first-failure option.
- Inventory and rate-limit state are per process. For several replicas behind
  a load balancer, keep the inventory on shared storage and accept that rate
  limits are per replica.
