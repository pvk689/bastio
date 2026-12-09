# Operations & testing

To deploy from scratch (infrastructure, production config, IdP, gateway, client, smoke
test checklist) see [`docs/deployment.md`](deployment.md). This document focuses on
the API, the client flow and administration.

## 1. Keycloak (self-hosted)

```bash
make dev-up   # postgres + redis + keycloak at http://localhost:8088 (admin/admin)
```

In Keycloak create:
- Realm `bastio`.
- Client `bastio-cli`, access type **public**, with **Device authorization grant** and **Standard flow** enabled, redirect URI `http://localhost/*`.
- Client scope `groups`: mapper "Group Membership" → token claim `groups` (or use realm groups).
- Device posture must come from **userinfo claims issued by the IdP** (a client cannot self-declare it via headers). Add the following user attributes/mappers as claims: `bastio_managed` (boolean), `bastio_client_version` (string, e.g. `0.2.0`), `bastio_device_os` (string, e.g. `linux`). The claim names can be changed via `BASTIO_OIDC_MANAGED_CLAIM`, `BASTIO_OIDC_CLIENT_VERSION_CLAIM`, `BASTIO_OIDC_DEVICE_OS_CLAIM`.
- Users + join a group, e.g. `engineering`. To use the admin UI, the user must belong to the
  IdP group `bastio-admins` (change via `BASTIO_ADMIN_GROUP`); only membership issued by the IdP
  counts as admin, a `source=local` group with the same name is not enough.


## 2. Running the control plane

```bash
export BASTIO_DEV_MODE=1          # use fake WireGuard peers + noop firewall (no root needed)
make run                        # or: go run ./cmd/bastiod
```

Admin configuration (in `config.yaml` or env):

| Config | Env | Default | Meaning |
| --- | --- | --- | --- |
| `admin.jwt_secret` | `BASTIO_ADMIN_JWT_SECRET` | Fixed secret in dev mode; required outside dev | Signs the HS256 admin JWT; **all replicas must share the same secret**. |
| `admin.group` | `BASTIO_ADMIN_GROUP` | `bastio-admins` | Name of the **source=idp** group allowed to exchange an access token for an admin JWT. |
| `admin.ttl` | `BASTIO_ADMIN_TTL` | `1h` | Admin JWT lifetime. |

There is no shared admin token: `X-Admin-Token` / `BASTIO_ADMIN_TOKEN` do not exist.
Every `/admin/*` (except `POST /admin/login`) requires
`Authorization: Bearer <admin JWT>`.

### Gateway agent (env-only, not in config.yaml)

| Env | Example | Meaning |
| --- | --- | --- |
| `BASTIO_GW_DESTINATIONS` | `10.29.0.0/16,10.57.0.0/16` | Comma-separated list of destination CIDRs this gateway serves; sent at `POST /gateway/register`, stored in `gateways.destinations TEXT[]`. An invalid CIDR is rejected with `400`. See `docs/gateways.md`. |

`BASTIO_GW_SUBNET` is the lease pool for peers, **not** a list of destinations; gateway
subnets must not overlap each other or the server subnet. The gateway host
must enable `ip_forward` itself and provide return routes/SNAT. `bastiogw` only renders
nftables firewall rules. The admin UI (`/ui/` → Gateways) shows the declared CIDRs; gateways
register themselves from the host, and the UI has no Add button.

`BASTIO_DEV_MODE=1` still uses real Postgres/Redis, so migrations and policy run for real; only the WireGuard/nftables data plane is replaced with fakes. Dev mode assigns a fixed secret automatically so E2E does not need to set `BASTIO_ADMIN_JWT_SECRET`. Drop this flag on a gateway that has `wg` + `nft` and `CAP_NET_ADMIN`.

When running **without** dev mode, `bastiod` fails closed if `server.public_url` is not HTTPS, `tls_cert`/`tls_key` are missing and `BASTIO_TLS_UPSTREAM=1` (trusted TLS proxy) is not set, or `BASTIO_ADMIN_JWT_SECRET` is empty/weak (< 16 characters or values such as `admin`, `change-me`, `dev-admin-jwt-secret`). Unauthenticated endpoints (`/device/code`, `/token`, `/admin/login`) and `/admin/*` have per-IP rate limiting using Redis Lua shared by all replicas, returning `429` with `Retry-After`.

## 3. Client flow

```bash
go run ./cmd/bastio login      # opens the SSO page in the browser (code pre-filled)
go run ./cmd/bastio gateways   # NAME REGION STATUS AUTO COVERS for your policy
go run ./cmd/bastio connect --dry-run   # prints the `ip`/`wg` commands instead of changing the network
go run ./cmd/bastio connect --gateway dev-gw   # explicit selection (repeatable or comma-separated)
go run ./cmd/bastio status
go run ./cmd/bastio policy --dest 10.10.1.5 --port 443 --proto tcp
go run ./cmd/bastio disconnect
```

`bastio login` opens the browser straight to the IdP's verification page when the IdP
provides `verification_uri_complete` (Keycloak does; the user code is pre-filled), so the
user only signs in with SSO. Opener order: `$BROWSER` (run as a command, never through a
shell), `xdg-open`, `wslview` on WSL, `open` on macOS, then `cmd.exe`/`powershell.exe` on
WSL. Only `http(s)` URLs are opened. For headless machines, scripts and CI use
`bastio login --no-browser` (or `BASTIO_NO_BROWSER=1`): nothing is opened and the URL and
code are printed. The URL and code are always printed to stderr as a fallback; opening the
browser is best effort, so a missing opener only prints a warning and login keeps polling.
Redirected stdout/stderr (pipes, files, E2E) also disables the browser automatically.

Gateway selection: with no `--gateway`, the client uses only gateways an admin marked
**Auto connect** (`auto_connect=true`); the embedded gateway still carries destinations no
remote gateway declares. `--gateway` takes gateway names (`embedded` is the local gateway),
repeatable or comma-separated, and the server uses exactly those. An unknown name is
`400 unknown_gateway`; a gateway the policy does not reach is `403 gateway_not_allowed`;
when no auto gateway can serve the policy the connect fails with `409 no_auto_gateway` and
a hint. Destinations served only by a gateway that was not selected are dropped from the
session, never silently sent through embedded. A full-tunnel session always has exactly
one profile. `bastio connect` replaces an existing session (including one left by
`--dry-run`): it tears the old data plane and server peers down first and continues only
if that succeeded; a normal `disconnect` still revokes the session.

Secrets are stored in the OS keychain (`security` on macOS, `secret-tool` or a 0600 file on Linux). The `state.json`, `wg.key` and `wg.conf` files all live in `~/.config/bastio` with `0600` permissions.

`bastio logout`/`bastio disconnect` always tear down the local tunnel first (restoring the default route if it was a full tunnel), and only then revoke the session on the server; if the session has already expired/been revoked, only local cleanup is done, and if the control plane is temporarily unreachable, `state.json` is kept and you are told to rerun `bastio disconnect`. `bastio login` is rejected while connected (run `bastio disconnect` first; `connect` itself replaces an existing session). The client only accepts an `https://` API URL or loopback `http://` (set `BASTIO_ALLOW_INSECURE_HTTP=1` for labs) and does not follow redirects. Interface names sent by the server are validated (an existing device is never overwritten/deleted); macOS uses `utun200+`.

Output: the default is human-readable text; add `--json` to `bastio status|whoami|login` (and every `bastio` command) to get a stable JSON object for scripts. In normal mode, login/connect progress (including the device-flow URL and code) is printed to stderr, while the result goes to stdout. `--json` also applies to `connect|disconnect|logout|renew` (stdout is a single JSON object). With `--json`, all instructions/progress keep going to stderr so that stdout contains only a single JSON object. The CLI uses Cobra output instead of adding a TUI dependency; see `AGENTS.md`. Administration is not in the CLI: use the admin web UI in §4.

## 4. Administration (admin web UI)

There is no admin CLI. Use the admin web UI at `https://<server>/ui/`
(dev: `http://localhost:8080/ui/`); the UI is a static asset (`web/admin/dist`, already
committed; rebuild with `make build-ui` when changing the UI) and calls the admin API directly.

Admin login flow (the same RFC 8628 device flow as the Bastio client):

1. The UI calls `POST /device/code` and shows the code + `verification_uri` to the user.
2. The user opens `verification_uri`, signs in to Keycloak/SSO and approves.
3. The UI polls `POST /token {"grant_type":"device_code","device_code":"..."}`
   to get a Bastio access token (opaque).
4. The UI calls `POST /admin/login {"token":"<access token>"}`. The server validates the
   token and requires the user to belong to the IdP group `bastio-admins`; when satisfied it returns
   `{access_token: <admin JWT>, expires_in, user_id, email}`.
5. Every `/admin/*` call afterwards uses `Authorization: Bearer <admin JWT>`. When the JWT expires
   (`admin.ttl`, default 1h), repeat the device flow; there is no admin refresh token.

Example of calling the API directly from a script (assuming `ACCESS` is a Bastio access token
belonging to the `bastio-admins` group):

```bash
API=https://bastio.example.com
JWT=$(curl -fsS -X POST -H 'Content-Type: application/json' \
  -d "{\"token\":\"$ACCESS\"}" "$API/admin/login" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
AUTH="Authorization: Bearer $JWT"

curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d @deploy/example-rule.json "$API/admin/rules"          # create a rule
curl -fsS -H "$AUTH" "$API/admin/rules"                    # list rules
curl -fsS -H "$AUTH" -X PUT -H 'Content-Type: application/json' \
  -d '{"status":"disabled"}' "$API/admin/users/<user-id>" # disable a user
curl -fsS -H "$AUTH" "$API/admin/audit?action=rule.update"
```

A rule can be updated in place (`PUT /admin/rules/{id}`): the rule is re-validated
before saving and the firewall of every active peer is re-applied as on
creation. If the PUT body has no `enabled`, the current value is kept (a disabled rule is not
turned on automatically). Groups with `source=local` get their membership assigned by an admin via
`PUT /admin/groups/{id}/members`; local membership **survives later
logins**, and the IdP `UpsertUser` only refreshes membership of `source=idp` groups.
Avoid naming a local group the same as an IdP group (the IdP will take that name). Groups
with `source=idp` are created by the IdP at login and are read-only via the admin API: renaming, changing the source,
deleting, or replacing membership all return `403 idp_group_readonly`; an admin cannot
grant themselves the `bastio-admins` group. When creating a rule, the group subject is the group **name**
(e.g. `engineering`), not a UUID. The UI uses the name and the engine matches by name.

`users disable` sets `users.status=disabled`, revokes all of the user's active
sessions, releases IP leases/removes peers immediately, and blocks subsequent `POST /sessions` with
`403 user_disabled` (an old access token can still read the policy but cannot open a
tunnel). An admin JWT issued earlier is also rejected immediately (`403 user_disabled`)
even if it has not expired, and a disabled user cannot exchange an access token for an admin JWT.
`users enable` only changes the status; the user must sign in again to get a new session. Every admin mutation writes `audit_events` with the actions
`rule.create|update|delete`, `group.create|update|delete|members.set`,
`user.status`, `session.revoke`, `gateway.delete`; filter with
`GET /admin/audit?action=<action>`. With an admin JWT, `actor_id` is the **real user ID**
from the JWT subject and the metadata has `via=admin_jwt`. Events never have
`actor_id=NULL` or `via=admin_token`.

Example rule (`deploy/example-rule.json`):

```json
{
  "name": "engineering-web",
  "priority": 10,
  "effect": "allow",
  "subjects": {"groups": ["engineering"]},
  "destinations": ["10.10.0.0/16"],
  "ports": [443],
  "protocols": ["tcp"],
  "dns": "10.42.0.1",
  "full_tunnel": false,
  "time_window": {"start": "08:00", "end": "18:00", "days": ["mon","tue","wed","thu","fri"]},
  "device_posture": {"min_client_version": "0.2.0"}
}
```

A rule with a smaller `priority` is evaluated first; a rule that matches later (higher priority) overrides, so use a high-priority rule to block a sub-CIDR. **At equal priority deny wins** (independent of rule name/order). No matching rule → **default deny**.

The firewall enforces **per rule**, without merging: each allow rule is a grant (its own destination + port + protocol), each deny rule with a destination/port/protocol is a drop; nftables evaluates from high priority to low, first match wins. So two rules `10.0.0.5:22/tcp` and `10.9.0.0/16:443/tcp` never open `10.9.x.x:22`, and a deny rule remains effective under full tunnel. A deny that lists only a port/protocol (no destination) denies that port to every destination, not everything.
- `protocols` must be one of `tcp, udp, icmp, icmpv6, igmp, gre, esp, ah, sctp, dccp` (stored lowercase) and `dns` is a comma-separated list of IPs; invalid → `400 invalid_rule`.
- Changing members/name/deleting a group, disabling/enabling a user, device login, and every minute (time window) all re-apply the firewall of connected peers. Renaming/deleting a group referenced by a rule by name → `409 group_in_use` (fix the rule first). The admin API returns `warnings` when some peers could not be re-applied.

`device_posture` is matched against values authenticated from the IdP's userinfo, mapped to the keys `managed`, `client_version`, `os`. The headers `X-Bastio-Managed`, `X-Bastio-Client-Version`, `X-Bastio-Device-OS` sent by the client are **ignored entirely** (they can be forged). The admin API `POST /admin/rules` checks CIDR/port/time window/`min_client_version` before saving and returns `400 invalid_rule` if invalid; a broken rule therefore does not break the whole policy system. The `enabled` field is stored exactly as sent (not turned on automatically).

A rule's `ports`/`protocols` are genuinely enforced in nftables (accept rules with `tcp dport`/`ip protocol`), not only part of the policy decision; remote gateways receive these two fields in the `firewall_apply` payload. A rule that specifies `ports` without a `protocol` is interpreted as both tcp and udp.

Adding or removing a rule immediately **re-applies the firewall for every session that has a peer**: the control plane re-evaluates policy using trusted group/posture from the DB, then re-applies on the embedded gateway or enqueues a new `firewall_apply` for remote gateways. No disconnect/reconnect is needed for revoked permissions to take effect (`/policy/stream` only updates routes on the client side).

The firewall renders two tables: `table ip bastio` for IPv4 and `table ip6 bastio` for IPv6, with the same ports/protocols. Each peer also gets an IPv6 address derived from the IPv4 lease using the fixed ULA prefix `fd00:7670:6e00::/64` (`peer.PeerIPv6`, e.g. `10.42.0.2` → `fd00:7670:6e00::a2a:2`); this `/128` address is in the peer's AllowedIPs on the server and gateway agent, and is additionally configured on the client. This way IPv6 is not dropped by WireGuard before reaching nftables. The prefix is a constant (not yet configurable); the Windows client (experimental) only configures IPv4 but still routes `::/0` into the tunnel in full tunnel mode.

## 5. API

Public: `GET /ui/` (admin web UI), `POST /device/code`, `POST /token`, `POST /admin/login`, `POST /sessions`, `GET /sessions/gateways`, `GET /sessions/current`, `DELETE /sessions/current`, `POST /logout` (revokes the token, no need to disconnect), `GET /policy`, `GET /policy/stream?version=N`. `bastio logout` calls this endpoint so the token is invalidated server-side even if it never connected.

`POST /sessions` (Bearer access token) keeps the flat fields for **profile 0** for
compatibility with old clients/scripts, and adds an optional `gateways` selection plus
`"selection": true`:

```json
{
  "interface": "wg0", "server_public_key": "...", "endpoint": "...",
  "assigned_ip": "10.43.0.2/32", "allowed_ips": ["10.29.0.0/16"],
  "profiles": [
    {"index": 0, "gateway_id": "<uuid>", "gateway_name": "dev-gw",
     "interface": "wg0", "server_public_key": "...",
     "endpoint": "dev.example.com:51820", "assigned_ip": "10.43.0.2/32",
     "assigned_ipv6": "fd00:7670:6e00::a2b:2/128",
     "allowed_ips": ["10.29.0.0/16"], "dns": "10.42.0.1", "mtu": 1420}
  ]
}
```

Each destination part of the policy is assigned to a selected/auto-connect gateway that
declares that CIDR; the session has a separate peer/IP lease for each gateway
(`gateway_id`), and CIDRs that no remote gateway declares use embedded (`gateway_id: ""`,
`gateway_name: "embedded"`). CIDRs declared only by a gateway that was not selected are
dropped from the session, never rerouted through embedded. A full tunnel rule returns only
**one** profile. The client learns which gateways it may use from
`GET /sessions/gateways` (`{gateways:[{id,name,region,status,auto_connect,destinations,covered}], selection:true}`),
which only lists gateways the user's policy reaches. The CLI's default text output still
uses profile 0 so the format is unchanged; scripts that need all profiles should call the
API directly (or use `--json` for a stable object). Disconnect/revoke/reaper/logout all
release every lease and enqueue cleanup commands to every gateway that has a peer.

Admin (header `Authorization: Bearer <admin JWT>`; missing/invalid JWT → `401`):
- users: `GET /admin/users`, `GET /admin/users/{id}`, `PUT /admin/users/{id}` (`{"status":"active"|"disabled"}`)
- groups: `GET|POST /admin/groups`, `GET|PUT|DELETE /admin/groups/{id}`, `GET|PUT /admin/groups/{id}/members`
- rules: `GET|POST /admin/rules`, `GET|PUT /admin/rules/{id}`, `DELETE /admin/rules/{id}`, `POST /admin/policy/test`
- sessions: `GET /admin/sessions`, `POST /admin/sessions/revoke` (idempotent: calling again returns `200 already_revoked`)
- audit: `GET /admin/audit?action=<action>&limit=N`
- gateway dead letters (read-only): `GET /admin/gateways/{id}/failed-commands?limit=&before=`. The Gateways screen shows a "Failed" column (red badge when >0, click to see id/type/target/error/created/failed, paginated with "Load more"); the raw payload is not shown; there is no retry/delete yet. Details in `docs/gateways.md`
- gateways: `GET /admin/gateways`, `PUT /admin/gateways/{id}` (`{"auto_connect":true|false}`, audited as `gateway.auto_connect`), `DELETE /admin/gateways/{id}` (returns `409 gateway_has_peers` if the gateway still has peers). The Gateways screen has an "Auto connect" toggle; agent re-registration never changes the flag.

Admin revoke of a session releases leases, removes the peer on the embedded gateway or
enqueues `peer_remove`/`firewall_remove` for remote gateways **immediately**;
the reaper still runs to clean up orphan/expired peers. The same cleanup path is used when
disabling a user.

`GET /policy/stream` is a 30-second long-poll: it returns immediately if `policy_version` differs from the value the client sent, otherwise `204`.

## 6. Testing

```bash
make all     # fmt + vet + test -race + build
make check   # validate config (no DB needed; local: BASTIO_DEV_MODE=1, production: TLS + strong JWT secret)
make migrate # apply migrations

bash e2e/main.sh && bash e2e/gateway.sh && bash e2e/ha.sh
sudo bash e2e/dataplane.sh   # real data plane: wg + nftables in a network namespace
bash e2e/vm/dataplane-vm.sh  # real data plane in a KVM VM kernel (needs /dev/kvm + qemu)
```

`dataplane.sh` needs `root`/`CAP_NET_ADMIN`, `wg`, `nft`, `ip` and the
`wireguard` module; the script builds its own bridge and two namespaces and cleans up fully afterwards.
This is where the real `wgctrl` + `nft -f -` flow is verified together with the control plane.
The other three scripts use `--dry-run` with a fake manager/firewall.

`vm/dataplane-vm.sh` adds hardware-virtualization isolation: it boots a real KVM VM
(`qemu-system-x86_64 -accel kvm -cpu host`) with Alpine from an initramfs, then runs
WireGuard + nftables live **in the guest kernel** (handshake, enforcing port/
protocol/destination, policy changes without reconnecting, IPv6, peer removal). The guest does not use the
project's Postgres/Redis/ports; the script cleans up its workdir/processes itself. See `e2e/README.md`.

## 7. Current limitations

- The gateway data plane only supports the Linux kernel WireGuard + nftables; the macOS client uses `wireguard-go`.
- Realtime revocation pushed down to the client is only via the `/policy/stream` long-poll (30s); there is no instant WebSocket push yet. See [gateways.md](gateways.md) and [ha.md](ha.md) for the multi-gateway/region and control plane HA.
- Admin access uses the SSO device flow + a short-lived JWT; before production you still need mTLS/JWT secret management and appropriate UI hardening/TLS termination (see `docs/ha.md`).
