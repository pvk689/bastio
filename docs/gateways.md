# Multi-gateway / region

## Model

- The **control plane** (`bastiod`) does not configure remote gateways directly. It writes commands to the `gateway_commands` table.
- The **gateway agent** (`bastiogw`) runs alongside the gateway, registers with a token, sends a heartbeat every 2s, fetches commands and applies them with `wgctrl` + nftables on that same machine.
- **Destination-based gateway selection**: each gateway declares a list of destination CIDRs (`destinations`, stored in `gateways.destinations TEXT[]`). When a client opens a session, the control plane takes the union of the `destinations` in the policy rules, splits it across the `online` gateways that declare exactly those CIDRs, and returns **one profile/peer per gateway** serving part of the destinations. Destinations that no gateway declares use the embedded local gateway. When several gateways declare the same CIDR, the choice is made by preferred region (`BASTIO_GATEWAY_REGION`) + round-robin within the `online` group whose `last_seen` is still fresh (`BASTIO_GATEWAY_STALE_AFTER`, default 2 minutes). Selection and `auto_connect` decide which of those gateways are eligible; see the section below for the drop-not-fallback rule.
- **Opt-in automatic selection**: every gateway has an admin-only `auto_connect` flag (default **off**). A client that names no gateway uses only gateways that both serve its policy and have `auto_connect = true`; the embedded gateway remains eligible for the remainder no remote gateway declares. A client can instead select gateways explicitly. Gateways an admin has not opted in are never used just because they are online, and agent registration/re-registration never changes this flag.
- **Multi-peer session**: each session has exactly one peer per `(session_id, gateway_id)`; every cleanup path (disconnect, revoke, reaper, logout, connect fail) releases **all** leases and queues cleanup commands to **every** gateway that has a peer. See `AGENTS.md §3`.

## Gateway selection and `auto_connect`

`POST /sessions` accepts an optional `gateways` array. The server always evaluates the
user's policy first; selection can only narrow the result, never grant a destination or a
gateway the policy does not reach.

- **No selection** (`"gateways"` absent or empty): use the `online` gateways that declare
  part of the policy and have `auto_connect = true`. The embedded gateway
  (`gateway_id: ""`, `gateway_name: "embedded"`) is always eligible for destinations that
  **no remote gateway declares**; the flag does not apply to embedded. If no profile remains
  (every policy destination is declared only by remote gateways that are not opted in or
  are offline), the request fails with `409 no_auto_gateway` and a hint to run
  `bastio gateways` or pass `--gateway`.
- **Explicit selection** (`"gateways": ["gw-a", "embedded"]`): use exactly the named
  gateways. Names are gateway names, and `embedded` is the reserved local gateway.
  An unknown name → `400 unknown_gateway`; a gateway whose declared destinations do not
  intersect the user's policy → `403 gateway_not_allowed`. A name that exists but is
  offline yields no profile for its destinations (they are dropped, not rerouted).
- **Drop, never fall back**: destinations served only by an unselected gateway are
  **removed from the session**. They never fall back to the embedded gateway and they are
  never pushed to another selected gateway. The embedded gateway only carries destinations
  that no remote gateway declares at all; this is what keeps the admin's routing decision
  (for example a compliance gateway) from being bypassed.
- **Full tunnel stays one profile**: with no selection, one `auto_connect` gateway is
  chosen (region preference + round-robin); with a selection, exactly one profile is
  returned from the selected usable gateways (`embedded` if that is what was selected).
- The response carries `"selection": true` so a client can tell that the server honoured
  the selection-capable API. A client that talks to an older server can detect the missing
  marker and should not assume the selection was applied.

The capability-aware gateway list is `GET /sessions/gateways` (Bearer Bastio access token,
same authentication as `POST /sessions`). It returns only gateways the user's policy can
reach, plus the embedded remainder:

```json
{
  "selection": true,
  "gateways": [
    {"id": "<uuid>", "name": "dev-gw", "region": "ap", "status": "online",
     "auto_connect": true, "destinations": ["10.29.0.0/16"],
     "covered": ["10.29.0.0/16"]},
    {"id": "", "name": "embedded", "region": "", "status": "online",
     "auto_connect": false, "destinations": [], "covered": ["10.77.0.0/16"]}
  ]
}
```

`covered` is the part of the user's policy the gateway would carry (the intersection
between the policy destinations and the gateway's declared destinations; for `embedded`,
the remainder no remote gateway declares). Gateways with no intersection are not listed,
so their names are not leaked to users who cannot use them.

`auto_connect` is set only by an admin:

- `PUT /admin/gateways/{id}` with `{"auto_connect": true|false}` (admin JWT; audit event
  `gateway.auto_connect`). `GET /admin/gateways` returns the field, and the admin UI has an
  "Auto connect" toggle per gateway.
- `POST /gateway/register` and identity-token re-registration never set or overwrite the
  flag, and neither does a bootstrap rebind. The migration (`0011`) adds it with
  `NOT NULL DEFAULT false`.

CLI: `bastio gateways [--json]` prints `NAME REGION STATUS AUTO COVERS`; `bastio connect
--gateway dev-gw` (repeatable or comma-separated, `embedded` is accepted) sends the
selection. When `connect` finds an existing session (including a `--dry-run` state) it
tears that session down first (data plane → server peers → local state) and continues only
if the teardown succeeded; the server-side `409 session_already_connected` is unchanged.


## Registering a gateway

On the control plane:

```bash
export BASTIO_GATEWAY_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"   # production: ≥32 characters, not a sample value
```

On each gateway:

```bash
export BASTIO_GW_CONTROL_URL=https://bastio.example.com
export BASTIO_GW_TOKEN=<bootstrap token>   # first-time bootstrap; afterwards this token is the gateway's identity (remove BASTIO_GW_TOKEN from the environment after the first registration)
export BASTIO_GW_NAME=sg-1
export BASTIO_GW_REGION=ap
export BASTIO_GW_ENDPOINT=sg1.example.com:51820
export BASTIO_GW_SUBNET=10.43.0.0/24
export BASTIO_GW_INTERFACE=wg0
export BASTIO_GW_DESTINATIONS=10.29.0.0/16,10.57.0.0/16   # destination CIDRs this gateway serves
go run ./cmd/bastiogw
```

`BASTIO_GW_DESTINATIONS` is a comma-separated list of CIDRs, sent in
`POST /gateway/register` and stored in the `gateways.destinations` column (`TEXT[]`). Every
CIDR must be valid: the control plane rejects a registration containing an invalid CIDR (`400`) and does not create
the gateway row. These are **rule destinations**, not an IP pool: `BASTIO_GW_SUBNET` is
only the lease pool for peers. A gateway's subnet must be a valid CIDR and must not
overlap the server (embedded) subnet or another gateway's subnet, otherwise IPAM would
hand out duplicate addresses. The control plane rejects this immediately on a new registration: invalid CIDR → `400
invalid_request`, overlap → `409 subnet_overlap`; re-registering with the identity
token (and a bootstrap rebind after losing the token) still keeps the stored subnet.

The agent generates/stores its private key at `gateway.key` (0600) and sends the public key to the control plane.
The WireGuard interface on the gateway must be configured with **that exact key** plus the listen
port from `BASTIO_GW_ENDPOINT` (`gatewayDeviceConfig` in `cmd/bastiogw`). If the manager
generates its own key, the client will encrypt the handshake to the registered public key, which nobody
holds. The API, peer and firewall are all correct, but the tunnel can never handshake. The bootstrap token is used only the first time: the control plane issues a **separate identity token** for each gateway, returns it in the response, and the agent stores it at `gateway.token` (0600, or `BASTIO_GW_TOKEN_FILE`). Subsequent heartbeats/command fetches use this identity token. This way many gateways can register with one bootstrap token without overwriting each other.

Re-registration policy (safe for connected clients): re-registering with the *identity token* only updates `interface`, `last_seen` and status; the stored identity fields (`name`, `region`, `endpoint`, `subnet`, `public_key`, `destinations`) are **not overwritten** even if the agent sends different values. To change them you must delete the gateway and register again with the bootstrap token. Never change the `destinations` of a gateway that has peers: the profiles of existing sessions would not match routing. Registering with the *bootstrap token* when the name already exists binds that name to a new identity token (keeping the gateway ID and command queue). This is the recovery path when the token file or the DB is lost. A name collision with a different identity token is rejected with `409 gateway_name_conflict`; the agent prints a clear message and stops instead of crash-looping.

Token recovery: if the identity token stored in the file is rejected (`401`) at registration or in heartbeat/poll, the agent deletes the token file, re-registers once with the bootstrap token and continues its loop. The number of consecutive recoveries is capped (3) to avoid spinning forever.

Offline status: an admin can set a gateway to `offline`; heartbeat and re-registration only update `last_seen` and never automatically switch `offline` → `online`. To return it to service an admin must act on the DB/primary API (or delete and re-register).

## One session, multiple gateways by destination

The design does not use a single transit gateway with routes to every network. Each
gateway declares its destination CIDRs; the client receives **one WireGuard profile/peer per
gateway** serving part of the policy, and the remainder goes through the embedded gateway.
Region/round-robin still applies when several gateways serve the same CIDR.

### Example

Register three gateways to the **same control plane/DB that serves clients**:

| Gateway | `BASTIO_GW_REGION` | `BASTIO_GW_ENDPOINT` | `BASTIO_GW_SUBNET` (lease pool) | `BASTIO_GW_DESTINATIONS` |
|---|---|---|---|---|
| dev-gw | `ap` | `dev.example.com:51820` | `10.43.0.0/24` | `10.29.0.0/16` |
| prod-gw-1 | `ap` | `prod1.example.com:51820` | `10.44.0.0/24` | `10.57.0.0/16` |
| prod-gw-2 | `us` | `prod2.example.com:51820` | `10.45.0.0/24` | `10.67.0.0/16` |

A rule allowing the union of the three destinations:
`destinations: ["10.29.0.0/16", "10.57.0.0/16", "10.67.0.0/16"]`. When the client
connects, `POST /sessions` returns three profiles:

| `gateway_name` | `endpoint` | `allowed_ips` | Peer/lease |
|---|---|---|---|
| `dev-gw` | `dev.example.com:51820` | `10.29.0.0/16` | 1 peer in `10.43.0.0/24` |
| `prod-gw-1` | `prod1.example.com:51820` | `10.57.0.0/16` | 1 peer in `10.44.0.0/24` |
| `prod-gw-2` | `prod2.example.com:51820` | `10.67.0.0/16` | 1 peer in `10.45.0.0/24` |

Each peer gets its own IP lease from that gateway's subnet (plus the IPv6 address
derived from the lease, as in the IPv6 section). The control plane enqueues `peer_add` +
`firewall_apply` to **each** `gateway_id`, with the ports/protocols from the rule; each
agent pulls only its own commands. On disconnect/revoke/reaper/logout, the control
plane releases **all** leases and enqueues `peer_remove`/`firewall_remove` to **every**
gateway that has a peer. Never clean up one peer and leave the remaining peers behind.

### Embedded remainder, full tunnel and network constraints

- Destinations nobody declares: if the rule still contains `10.77.0.0/16` and no gateway
  claims that CIDR, the client gets an additional profile `gateway_id: ""`,
  `gateway_name: "embedded"`, with the server's endpoint/subnet (`10.42.0.0/24`) and
  `allowed_ips: ["10.77.0.0/16"]`. Destinations declared by a remote gateway that is
  offline or not selected are **not** moved to embedded: they are dropped from the
  session (drop, never fall back). Only destinations no remote gateway declares at all
  are embedded-eligible.
- Full tunnel: a rule with `full_tunnel: true` returns only **one** profile
  (with a default route `0.0.0.0/0` + `::/0` and a host route to the endpoint); no
  extra profile is created per gateway. The bastiogw agent must be upgraded before enabling
  IPv6/full tunnel on a remote gateway (see the old-agent warning below).
- Subnets are lease pools, not destinations: the `BASTIO_GW_SUBNET` values must not
  overlap the server subnet `10.42.0.0/24` or each other; if they overlap, IPAM
  may hand out the same address to two peers. Destination CIDRs and lease pools are two different
  concepts, so do not merge them.
- Gateway host responsibilities: the machine running bastiogw must enable `net.ipv4.ip_forward` itself
  (and IPv6 if there are IPv6 rules), have a route to each destination network, and those networks must
  route back to the gateway's lease subnet or the source must be SNATed at the gateway.
  The agent **only renders nftables** (`table ip bastio` / `table ip6 bastio`: accept by
  destination + ports/protocols, drop by peer IP). It does **not** enable forwarding
  and does **not** configure masquerade/return routes. Without these steps the peer is still
  created and the firewall still enforces, but traffic never reaches the destination.
- No separate control plane/DB is needed for dev (unlike a single transit gateway): the dev/prod
  gateways all register together, and each gateway only receives the destinations it declares; region is used only
  to choose among gateways serving the same CIDR. Site-to-site tunnels between
  sites (if any) remain ordinary WireGuard, configured outside this control plane.

## Re-registration, rebind and validation

- `POST /gateway/register` validates `name`, `region`, `interface`
  (`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`), `endpoint` (`host:port`) and `public_key`
  (a valid WireGuard key): invalid → `400 invalid_request`, no gateway is created.
- The bootstrap token is **one secret shared by the whole fleet**: if anyone holding it could rebind the name of
  a live gateway, they would take over the command channel and ack-and-drop `peer_remove`. Therefore the bootstrap
  token can only rebind an existing name when the `public_key` **matches** the stored one AND one of two conditions holds: an admin has "armed" it
  (`POST /admin/gateways/{id}/rebind`, valid for 10 minutes, single use) or the gateway is stale
  (no heartbeat for longer than `BASTIO_GATEWAY_STALE_AFTER`). Otherwise `409 gateway_name_conflict`; the agent prints
  instructions instead of crash-looping. It is recommended to remove `BASTIO_GW_TOKEN` from the agent environment after the first registration.
- Dead letter: after 5 failed apply attempts the agent calls `POST /gateway/commands/nack` with `attempts` (the number of times the agent actually tried, taken from an in-memory tally; written to `gateway_commands.attempts` and shown in the "Tries" column; the tally is lost when the agent restarts so a command that failed across restarts may report lower than the true total; an old agent that does not send `attempts` can still nack, and the store adds 1 as before; `attempts` must be 1..1000, outside that range → `400 invalid_request`; bound to `gateway_id` like ack); a command with
  `failed_at` leaves the poll window and never blocks the commands behind it (unlike before, when 100 broken commands
  meant `peer_remove` never arrived). `GET /admin/gateways` returns `FailedCommands` for admins to
  investigate; the list is at `GET /admin/gateways/{id}/failed-commands?limit=50&before=<id>` (read-only,
  `requireAdmin`, newest first, keyset: `{commands:[{id,gateway_id,kind,target,public_key,
  last_error,attempts,created_at,failed_at}], has_more, next_before}`; `limit` max 200; an id that is not
  a UUID → `400`). The raw payload is **not** returned, only `ip`/`assigned_ip` as `target` and
  `public_key`. There is no retry/delete yet. Admin UI: Gateways → the red "N failed" badge opens the list. Within a batch, a failed command holds back the commands after it with the same target (peer key / client IP) so
  retrying the old command does not make the policy broader or bring back a revoked peer. The cursor still only advances past a contiguous run of
  resolved commands (ack or nack).

## Control commands

| kind | payload | effect |
|---|---|---|
| `peer_add` | `peer_id, public_key, assigned_ip, allowed_ips` | add a WireGuard peer and bind counters to the server row |
| `peer_remove` | `peer_id, public_key` (`peer_id` optional for old control planes) | remove a peer; legacy commands still remove by key |
| `firewall_apply` | `ip, public_key, grants[], denies[], v` | replace the client's entire nftables policy: each allow rule is a `grant`, each deny rule with a destination/port/protocol is a `deny` (`{priority, destinations, ports, protocols}`); `v` = 2 |
| `firewall_remove` | `ip, public_key` | remove the client's rules/sets; **skipped** if the IP has been reassigned to another key (owner) |

Each command carries a `gateway_id`: the control plane enqueues `peer_add`/`firewall_apply` for **each** gateway serving the session, and `peer_remove`/`firewall_remove` for **each** gateway during cleanup. The agent acks by `id` and fetches new commands after the `since` cursor. Unacked commands remain but will not be fetched again (`delivered_at` is set on ack).

Gateway `GET /gateway/state` includes the database `peer_id` for every peer. Every 30 seconds, the agent reports identified peers in batches of at most 256 to `POST /gateway/telemetry`; the complete pass has a 3-second deadline and sequential requests (maximum concurrency 1), and a failed batch does not prevent later batches from being attempted. Counters are keyed by gateway and peer row (not public key/IP), ownership is checked against an active row before writing, and Redis snapshots expire after 90 seconds. Reports never include endpoints. Peers without IDs (legacy/resync state) remain configured but are omitted from telemetry; a legacy `peer_remove` without `peer_id` remains valid. The agent caps a collection pass at 65,536 peers, then resumes at the next offset on the next pass; fleets beyond this cap are covered over multiple passes.

### Grants/denies payload: bastiogw MUST be upgraded before enabling (no compatibility mode)

`firewall_apply` carries per-rule grants and denies, not flat `destinations/ports/protocols`. Merging several rules
into three flat sets opens combinations that no rule grants (an ssh rule `10.0.0.5:22` + a
web rule `10.9.0.0/16:443` → opens `10.9.x.x:22`), and `deny` rules were ignored under full
tunnel. Each rule is its own grant/deny, and nftables evaluates by **descending
priority, first match wins** (same priority: deny first); the last lines are
`ip saddr <client> drop` then `iifname "<iface>" drop`.

- **Upgrade every bastiogw agent to this version BEFORE upgrading the control plane to the version
  that emits the new payload** (or immediately after, accepting failed commands): there is no compatibility
  mode. Old agents ignore `grants/denies`, do not see `destinations`, and so install an
  empty policy = **drop everything** for that client (fail-closed, never broadening permissions).
  New agents reject a `firewall_apply` missing `v: 2` (the command is not acked, retried 5 times).
- At the same time the new agent calls `GET /gateway/state`, so an old control plane (without that
  endpoint) makes the new agent hold commands and log `state sync`, so upgrade the control plane before
  or together with the agent.
- During a rolling upgrade, if an old agent must keep running temporarily: that gateway drops every new
  client until upgraded; do not enable full tunnel / IPv6 rules on an old gateway (the old
  agent has no `ip6` table and fails `nft -f -`; the command is not acked, skipped after 5 attempts).

### Resync on startup (fail-closed after restart)

WireGuard peers survive a restart in the kernel, but the firewall's client list
(in memory) is lost; commands that were already acked are not resent. Therefore:

- The ruleset always has `iifname "<iface>" drop` in the `forward` chain of both `ip bastio` and
  `ip6 bastio`, even with 0 clients; `destroy table` and recreation happen in the same
  `nft -f -` transaction so there is never a moment without the default drop.
- On startup (and after every re-registration), the agent calls `GET /gateway/state` before
  applying any command: it receives `{peers:[{public_key,assigned_ip,allowed_ips}], firewall:[{ip,
  public_key,grants,denies,v}]}`, the desired state of that gateway itself, then runs
  `Firewall.Sync` (replaces all clients in one transaction) and `SyncPeers`
  (`ReplacePeers`: add missing peers, **remove peers with no row in the DB**). Commands
  not yet acked are applied afterwards (idempotent). If sync fails (other than 401) → the agent holds
  commands and retries, and does not apply commands to an unsynchronized data plane.
- bastiod (embedded) does the same before accepting requests (`Server.SyncEmbedded`): it syncs
  the embedded firewall + peers from the DB; a sync failure is a startup failure.

The agent **does not ack a command that failed to apply** and does not advance `since` past it, so the command is retried on the next poll. After 5 failures, the command is logged and skipped (it stays undelivered for admins to investigate) instead of spamming the log forever. The cursor only advances after `POST /gateway/commands/ack` returns successfully; if the ack fails with `5xx`, the commands are fetched and applied again on the next poll. ACK is always scoped to the authenticated gateway (`AND gateway_id = $1`), so one gateway cannot ack another gateway's commands.

## API

- `POST /gateway/register` (Bearer gateway/bootstrap token; payload has `destinations: ["10.29.0.0/16"]`; returns the identity `token` when using bootstrap)
- `POST /gateway/heartbeat`
- `GET /gateway/state` (Bearer gateway token): the gateway's own desired state: live peers + each client's firewall policy (see "Resync on startup")
- `GET /gateway/commands?since=N`
- `POST /gateway/commands/ack`
- `POST /gateway/commands/nack` (`{ids, reason, attempts?}`, optional `attempts` 1..1000): dead-letters commands the agent gave up on
- `POST /admin/gateways/{id}/rebind` (admin JWT): allows re-registration with the bootstrap token for 10 minutes
- `PUT /admin/gateways/{id}` (admin JWT): `{"auto_connect": true|false}`; audit event `gateway.auto_connect`
- `GET /admin/gateways` (admin JWT): lists gateways, region, status, last_seen, `destinations` (the declared CIDRs; the UI shows them in the "Destination CIDRs" column) and `auto_connect`
- `GET /sessions/gateways` (Bearer access token): the selection-aware list of gateways the user's policy can reach + the embedded remainder and `"selection": true` (see above)
- `POST /sessions` (Bearer access token; optional `gateways: ["gw-a", "embedded"]`): returns the flat fields of profile 0 plus `profiles: [{index, gateway_id, gateway_name, interface, server_public_key, endpoint, assigned_ip, assigned_ipv6, allowed_ips, dns, mtu}]` and `"selection": true`; `gateway_id: ""` / `gateway_name: "embedded"` is the embedded gateway. Errors: `400 unknown_gateway`, `403 gateway_not_allowed`, `409 no_auto_gateway`
- `DELETE /sessions/current` with `{"keep_session": true}` removes the caller's peers/leases but keeps its token valid; the CLI uses this internally when `connect` replaces an existing tunnel. A normal DELETE still revokes the session.
- `DELETE /admin/gateways/{id}` (admin JWT): rejected (`409 gateway_has_peers`) if the gateway still has peers. Migration `0004` uses `ON DELETE SET NULL` for `peers.gateway_id`, so deleting while peers exist would lose the remote gateway's identity with no command to clean up the peers; disconnect/revoke the sessions first.

## Testing

```bash
make build-gw
BASTIO_GW_DRY_RUN=1 BASTIO_GW_DESTINATIONS=10.29.0.0/16 ... ./bin/bastiogw
# no root/kernel WG needed, still registers + receives real commands
```

`e2e/gateway.sh` verifies registering gateways with disjoint CIDRs and mixed `auto_connect`,
explicit and automatic selection, the no-auto error, the exact profile/AllowedIPs set per
selection, destination drops (never embedded fallback), one-profile full tunnel, peer/lease
cleanup on every selected gateway, and the CLI `connect --gateway` replacement path.

See `docs/ha.md` for running multiple control plane replicas sharing PostgreSQL/Redis.
