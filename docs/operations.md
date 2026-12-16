# Operations & testing

To deploy from scratch (infrastructure, production config, IdP, gateway, client, smoke
test checklist) see [`docs/deployment.md`](deployment.md). This document focuses on
the API, the client flow and administration.

## Monitoring (opt-in)

The Prometheus exposition endpoint is disabled by default. Enable it per
`bastiod` replica with `BASTIO_METRICS_ADDR=127.0.0.1:9090` (or
`monitoring.addr` in YAML). Only explicit IPv4/IPv6 loopback IPs and valid TCP
ports are accepted; hostnames and wildcard binds are rejected. Scrape
`http://127.0.0.1:9090/metrics` locally. The listener is separate from the
application HTTP server and is not proxied by nginx. In containers, loopback is
inside the container; use a local sidecar/network namespace or an authenticated
local tunnel rather than publishing the port.

The bounded snapshot emits active session/peer gauges and healthy/stale gateway
and gateways-with-failed-commands gauges. Gateway state is the view observed by
this replica; shared database totals are duplicated across HA replicas and must
not be summed. Scrapes return `503` on snapshot errors/timeouts (never synthetic
zeroes). No user, session, peer, gateway, IP, or error labels are exported.
Maintenance reconcile/lock failures, Redis lease ensure failures/owner conflicts,
and reaper tick failures are process-local counters. In HA they are deliberately
not a shared deduplicated counter: inspect each replica and do not sum them as a
fleet-wide total.

Example safe local Prometheus scrape job (run Prometheus on the same host):

```yaml
scrape_configs:
  - job_name: bastio-local
    metrics_path: /metrics
    static_configs:
      - targets: [127.0.0.1:9090]
```

Useful starting alerts: `bastio_gateways_stale > 0` and
`bastio_gateways_with_failed_commands > 0` (page only if sustained, e.g. with
`for: 5m`), plus `increase(bastio_reaper_failures_total[5m]) > 0`,
`increase(bastio_maintenance_failures_total[5m]) > 0`, or
`increase(bastio_lease_ensure_failures_total[5m]) > 0`; alert on scrape failures
separately. Gateway gauges and failure counters are per-replica observations,
not additive fleet counts.

## 1. Google OIDC (the only identity provider)

Bastio is a **confidential OIDC web client** of Google; the device
authorization grant and IdP-sourced groups/posture were removed. In the Google
Cloud console:

1. Create (or reuse) a project and an **OAuth consent screen**. "Internal" is
   not required: personal Gmail accounts are allowed (no `hd` restriction).
2. Create **Credentials → OAuth client ID → Web application**.
3. Add the authorized redirect URI `https://<server.public_url>/auth/google/callback`
   (dev: `http://localhost:8080/auth/google/callback`).
4. Put the client id/secret into `oidc.client_id` / `oidc.client_secret`
   (`BASTIO_OIDC_CLIENT_ID`, `BASTIO_OIDC_CLIENT_SECRET`). The default issuer is
   `https://accounts.google.com`; `oidc.scopes` defaults to
   `openid email profile` and `openid` is mandatory (the ID token is the
   identity).
5. Set `admin.emails` / `BASTIO_ADMIN_EMAILS` to the Google addresses of the
   operators who may use `/ui/` and the admin API. There is no admin group any
   more; matching is case-insensitive.

There are no groups on the IdP side. A user is created on first login with **no
groups** and connects to nothing (default deny) until an admin assigns a local
group to a rule. Device posture is no longer issued or populated: rules that
contain a `device_posture` block are rejected with `400 invalid_rule`; old rows
keep evaluating against the legacy `users.device_posture` value so an upgrade
does not lock anybody out.

The compose files, the pipe-to-shell installer and the admin UI use the same
Google flow. The only IdP container in the repo is the opt-in mock `fakeidp`
(dev/E2E, `--trial`, or `deploy/docker-compose.yml --profile trial`); it is never
started by a normal install.

## 2. Running the control plane

```bash
export BASTIO_DEV_MODE=1          # use fake WireGuard peers + noop firewall (no root needed)
make run                        # or: go run ./cmd/bastiod
```

Admin configuration (in `config.yaml` or env):

| Config | Env | Default | Meaning |
| --- | --- | --- | --- |
| `admin.jwt_secret` | `BASTIO_ADMIN_JWT_SECRET` | Fixed secret in dev mode; required outside dev | Signs the HS256 admin JWT; **all replicas must share the same secret**. |
| `admin.emails` | `BASTIO_ADMIN_EMAILS` | (none; required in production) | Comma-separated, case-insensitive allowlist of Google addresses allowed to obtain an admin JWT. Checked again on every `/admin/*` request, so removing an address revokes an already-issued JWT. |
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

When running **without** dev mode, `bastiod` fails closed if `server.public_url` is not HTTPS, `tls_cert`/`tls_key` are missing and `BASTIO_TLS_UPSTREAM=1` (trusted TLS proxy) is not set, `oidc.client_secret`/`admin.emails` are empty, or `BASTIO_ADMIN_JWT_SECRET` is empty/weak (< 16 characters or values such as `admin`, `change-me`, `dev-admin-jwt-secret`). Unauthenticated endpoints (`/auth/google/start`, `/auth/google/callback`, `/auth/login`, `/token`, `/admin/login`) and `/admin/*` have per-IP rate limiting using Redis Lua shared by all replicas, returning `429` with `Retry-After`.

## 3. Client flow

Production install is system-wide because `connect` needs `CAP_NET_ADMIN`:

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
```

The installer requires root, downloads `bastio-<os>-<arch>.tar.gz` plus its
`.sha256`, verifies the digest and installs `/usr/local/bin/bastio` (0755
root:root). It writes no config, state or token. Then:

```bash
BASTIO_KEYCHAIN=file bastio login   # remembered for the root connect
sudo bastio connect                 # no --preserve-env=HOME needed
bastio status                       # no root needed
sudo bastio disconnect              # the data-plane teardown needs root
sudo bastio update                  # replace /usr/local/bin/bastio
bastio update --check               # no root needed
```

`sudo bastio connect` resolves `SUDO_USER` through the system account database
and uses that user's home/config directory (`~/.config/bastio`), never root's.
`XDG_CONFIG_HOME` is ignored under sudo because it comes from the caller's
environment and could point at `/etc` or another user's home. Every file it
writes (`state.json`, `wg.key`, `wg.conf`, the lock files and the 0600
keychain-file fallback) is chowned to `SUDO_UID:SUDO_GID`, and the config
directory is repaired if an older client left it root-owned. The directory must
be a real directory: a symlink is refused, and `wg.key`/`wg.conf` are opened
without following a symlink. If the invoking user cannot be resolved, the
command fails instead of silently using root's config. `bastio login` under sudo
is refused with the two-step hint (sign in as the user, connect with sudo), so a
login can never write root-owned tokens into the user's config. `bastio status`,
`bastio whoami` and `bastio update --check` work as the user. While a tunnel is
up, `disconnect` and `logout` need root: a non-root run fails with
`sudo bastio disconnect` / `sudo bastio logout` before revoking the session or
clearing state.

`state.lock` and `refresh.lock` are persistent files locked through OS locks
held on open file descriptors (Unix `flock`, Windows `LockFileEx`). Files are
never removed on release, avoiding locking a new inode while another process
holds the old one. Before changing mode or ownership, the client rejects
symlinks, non-regular files, hardlinks, and (under sudo) files owned by another
user. Process exit releases the lock automatically; waiting times out after five
seconds.

**Upgrade note:** stop all old Bastio CLI processes before running the new
version. The old marker-file lock and the new OS lock do not coordinate across
versions, so old and new clients must not run simultaneously against the same
config directory. Existing marker files are accepted as lock files by the new
client, but that does not provide mixed-version mutual exclusion.

A desktop keyring belongs to the user's session and root cannot open it. A
system install therefore uses the 0600 file backend:
`BASTIO_KEYCHAIN=file bastio login` records that choice in a small
`keychain-backend` marker in the config directory, and every later process
(including sudo) uses the same file; without the marker root reports the keyring
as unavailable and the hint names the login command. A headless login whose
keyring is missing/fails falls back to the file and records it automatically.
`BASTIO_KEYCHAIN=keyring` switches back to the platform keyring (non-sudo). A
keyring and a file copy are never kept as two active tokens: a keyring write
removes the file, and a file write clears the old keyring entry.

On the Linux data plane, root keeps its own teardown record in `/run/bastio/<uid>/session.json`
(0700 directory, 0600 file, root:root). Root `disconnect`/`logout` delete an
interface only after verifying via wgctrl that it is a WireGuard device carrying
that session's public key, and restore routes only from this record; a tampered
`state.json` naming `eth0` or a fake gateway is refused. A session created by an
older client has no record: remove its device once with
`sudo ip link del <iface>` and retry. An upgrade from the
`sudo --preserve-env=HOME` flow may find a root-owned `~/.config/bastio`; one
`sudo bastio status` (or any command after the upgrade) repairs the directory
and the state/key/token files to `SUDO_UID:SUDO_GID` before it runs.

The root-owned teardown record and the sudo-to-root ownership boundary are
Linux-only. The experimental macOS/Windows clients run per-user, have no
`/run/bastio` record and keep the previous teardown path.

A root shell started with `sudo -i` keeps `SUDO_USER`, so bastio still uses the
invoking user's config; `env -u SUDO_USER bastio ...` addresses root's own config.

Development commands (from a checkout):

```bash
go run ./cmd/bastio login      # opens the Google sign-in URL, then paste the code it shows
go run ./cmd/bastio login --no-browser --code XXXX-XXXX   # headless/scripted
go run ./cmd/bastio gateways   # NAME REGION STATUS AUTO COVERS for your policy
go run ./cmd/bastio connect --dry-run   # prints the `ip`/`wg` commands instead of changing the network
go run ./cmd/bastio connect --gateway dev-gw   # explicit selection (repeatable or comma-separated)
go run ./cmd/bastio status
go run ./cmd/bastio policy --dest 10.10.1.5 --port 443 --proto tcp
go run ./cmd/bastio update --check   # is a newer CLI release available?
go run ./cmd/bastio disconnect
```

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

Secrets are stored in the OS keychain (`security` on macOS, `secret-tool` or a 0600 file on Linux). The `state.json`, `wg.key` and `wg.conf` files all live in `~/.config/bastio` with `0600` permissions. `BASTIO_KEYCHAIN=file` selects the 0600 file backend and remembers it for later processes; `BASTIO_KEYCHAIN=keyring` goes back to the platform keyring; `auto`/unset follows the remembered choice (or the platform default). Under sudo the keyring is never used: without the remembered file choice root reports the keyring as unavailable instead of reading a possibly stale file copy. A Keychain miss on macOS also falls back to the file, and `Delete` clears both stores so a later mode switch cannot resurrect an old token.

`bastio logout`/`bastio disconnect` always tear down the local tunnel first (restoring the default route if it was a full tunnel), and only then revoke the session on the server; if the session has already expired/been revoked, only local cleanup is done, and if the control plane is temporarily unreachable, `state.json` is kept and you are told to rerun `bastio disconnect`. With the system-wide install, run `sudo bastio disconnect` (or `sudo bastio logout`) while the device is up: deleting the WireGuard interface needs root, while `bastio status` does not. A non-root `disconnect`/`logout` while the tunnel is up fails and keeps the state instead of revoking the session and leaving the device. Root reads the `/run/bastio` record and verifies that each interface is a WireGuard link with the session key before deleting it; a missing record (session from an older client) requires one manual `sudo ip link del <iface>`. `bastio login` is rejected while connected (run `bastio disconnect` first; `connect` itself replaces an existing session). The client only accepts an `https://` API URL or loopback `http://` (set `BASTIO_ALLOW_INSECURE_HTTP=1` for labs) and does not follow redirects. Interface names sent by the server are validated (an existing device is never overwritten/deleted); macOS uses `utun200+`. A failed `connect` removes the tunnel interface it created (restoring a full tunnel's default route first), so a retry does not fail with `File exists`; if an older client left one behind, remove it with `sudo ip link del <iface>`.

`bastio update` upgrades the CLI binary itself. It asks the public GitHub API for the
latest release (`https://api.github.com/repos/pvk689/bastio/releases/latest`, no token),
compares the tag with `bastio --version` as a semantic version (a leading `v` is stripped;
a non-semver `dev-*` build counts as older and says so), downloads
`bastio-<os>-<arch>.tar.gz` and its sibling `.sha256` from the release, verifies the
SHA-256 (mandatory) and extracts only `bin/bastio` after rejecting absolute paths, `..`,
symlinks, hardlinks and oversized archives. The new binary is written to a temporary file
in the same directory as `os.Executable()`, fsynced and renamed over the old one, keeping
its owner and mode; a failure leaves the old binary intact. Only `https://` URLs are fetched,
including asset redirects (a dedicated download client; the API client keeps its
no-redirect policy). `--check` stops after the release metadata and downloads nothing;
`--json` prints exactly one object on stdout (`current`, `latest`, `tag`, `up_to_date`,
`update_available`, `updated`, `check`, plus `asset`/`path`/`note` when relevant) and
all progress on stderr. A system-wide binary (`/usr/local/bin/bastio`, root:root) can only
be replaced by root: as the user the command stops before downloading with
`hint: run 'sudo bastio update'`; `bastio update --check` works without sudo. With sudo the
installed binary is `root:root 0755`: a root-owned copy keeps its mode, while a copy that
was owned by a normal user is forced back to root:root (with a note) so that user cannot
replace code root later runs. A per-user `~/.local/bin` install (from
`install.sh --mode=client`) updates as that user. Windows cannot replace a running
executable: the old file is renamed to `bastio.exe.old`, which can be deleted after the
command exits. Nothing else is updated: no `bastiod`/gateway, no package manager, and
`state.json`, tokens and keychain entries are never touched.

Output: the default is human-readable text; add `--json` to `bastio status|whoami|login` (and every `bastio` command) to get a stable JSON object for scripts. `login` always prints the sign-in URL and the paste prompt to stderr, so stdout is either the human result or (with `--json`) exactly one JSON object; `--code`/`BASTIO_LOGIN_CODE` skip the prompt and `--no-browser`/`BASTIO_NO_BROWSER=1` skip opening a browser. `--json` also applies to `connect|disconnect|logout|renew`. The CLI uses Cobra output instead of adding a TUI dependency; see `AGENTS.md`. Administration is not in the CLI: use the admin web UI in §4.

## 4. Administration (admin web UI)

There is no admin CLI. Use the admin web UI at `https://<server>/ui/`
(dev: `http://localhost:8080/ui/`); the UI is a static asset (`web/admin/dist`, already
committed; rebuild with `make build-ui` when changing the UI) and calls the admin API directly. After sign-in, the Dashboard is the default page; its 30-second snapshot refresh pauses in hidden tabs and includes an explicit snapshot timestamp.

Admin login flow (the same Google OIDC flow as the Bastio client, with
`context=ui`):

1. The UI opens `GET /auth/google/start?context=ui`; the server stores state +
   PKCE and redirects to Google.
2. The user signs in; Google redirects to `GET /auth/google/callback`, which
   verifies the ID token, creates/updates the user and redirects to
   `{public_url}/ui/?login_code=<code>` (the code is single use, 5 minutes).
3. The UI calls `POST /admin/login {"login_code":"<code>"}`. The server consumes
   the code, checks the **current** email against `admin.emails` (and that the
   account is active) and returns
   `{access_token: <admin JWT>, expires_in, user_id, email}`.
4. Every `/admin/*` call afterwards uses `Authorization: Bearer <admin JWT>`. When
   the JWT expires (`admin.ttl`, default 1h), repeat the flow; there is no admin
   refresh token. A code minted for `context=cli` is refused here (`403
   admin_forbidden`), so a code pasted into the terminal cannot become an admin
   credential.

The UI does this automatically: after the callback it reads `?login_code=`, posts
it to `/admin/login` and strips the parameter with `history.replaceState`. The
context split is enforced server-side, so a code minted for the CLI is refused.

Example of calling the API directly from a script (assuming `LOGIN_CODE` is a
`context=ui` login code obtained through the flow above):

```bash
API=https://bastio.example.com
JWT=$(curl -fsS -X POST -H 'Content-Type: application/json' \
  -d "{\"login_code\":\"$LOGIN_CODE\"}" "$API/admin/login" |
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
turned on automatically). All groups are **local**: an admin creates them and assigns members with
`PUT /admin/groups/{id}/members`. A Google login only refreshes the user's
profile and **never** touches memberships, so an assigned group survives every
login. Migration 0012 converts groups that were `source=idp` into local groups,
so rules that reference them keep working. `source=idp` no longer exists: creating
or converting a group to `idp` is rejected (`400 invalid_request`), and a legacy
`source=idp` row left in the database stays read-only (`403 idp_group_readonly`).
Admin rights cannot be granted through a group at all; they come only from
`admin.emails`. When creating a rule, the group subject is the group **name**
(e.g. `engineering`), not a UUID. The UI uses the name and the engine matches by name.

`users disable` atomically sets `users.status=disabled` and revokes all of the user's
sessions in PostgreSQL while holding the same user-row lock used by session creation.
Thus a concurrent login either commits before disable and is included in revocation, or
fails closed. Peer/lease cleanup follows after commit; failures are reported as warnings
and retried without reopening access. Disabled users cannot validate or refresh old access
tokens (`403 user_disabled`); re-enabling does not revive those revoked sessions. An
admin JWT issued earlier is also rejected immediately, and a disabled user cannot exchange
a login code for an admin JWT.

Refresh rotation consumes the old refresh token in Redis before checking/renewing its
PostgreSQL session. If disable commits before `ExtendSession`, the refresh request fails
because the session is revoked; the previously written Redis token entries are unusable
against the revoked session. If refresh completes first, disable subsequently revokes that
session, so neither rotated token works after re-enable. The gated real-PostgreSQL auth
regression `TestRefreshDisableReenableOrdering` exercises both orders with a test-only
barrier (no sleeps).
`users enable` only changes the status; the user must sign in again to get a new session. Every admin mutation writes `audit_events` with the actions
`rule.create|update|delete`, `group.create|update|delete|members.set`,
`user.status`, `session.revoke`, `gateway.delete`; session lifecycle events are
`session.create|replace|delete`. With an admin JWT, `actor_id` is the **real user ID**
from the JWT subject and the metadata has `via=admin_jwt` plus `source_ip` and
`user_agent` when available. Session lifecycle events carry the user's ID as
`actor_id` and `source_ip`/`user_agent` without `via=admin_jwt`. `GET /admin/audit`
returns `ActorEmail` and `ActorName` resolved from `users` (empty when the user
row was deleted or the event has no actor; the UI labels those as "Deleted user"
and "Unknown actor" while keeping `Actor` as the stored user ID). Events never have
`actor_id=NULL` or `via=admin_token` for admin mutations.

Login audit events are recorded for successful and failed one-time-code
exchanges as `auth.login` for CLI (`context=cli`) and admin UI (`context=ui`).
Metadata contains only fixed `outcome` (`success`/`failure`) and `reason` codes
plus fixed context. Actors are recorded only when the exchange returned a
verified identity; invalid/expired codes and failures whose code consumer does
not return an identity remain actor-unknown. Login events never use
`via=admin_jwt`; admin-JWT mutations keep that
marker. Audit-write failure is best-effort and does not change the login result.
Malformed bodies rejected before exchange, Google callback failures before code
issuance, rate-limited requests, and refresh-token operations are not recorded
as login audit events.

If an audit write fails after a mutation has committed, the API does not imply
rollback: it logs the backend error server-side and returns a `warnings` entry
where the response contract supports it. Session cleanup failures after token
revocation or user disable are logged and reported as warnings; rows and leases
remain for retry according to the peer cleanup/reaper contract. Internal
database/driver/backend errors are logged server-side and returned only as
fixed API descriptions; validation and classified not-found errors remain
actionable without exposing backend details.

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
  "time_window": {"start": "08:00", "end": "18:00", "days": ["mon","tue","wed","thu","fri"]}
}
```

A rule with a smaller `priority` is evaluated first; a rule that matches later (higher priority) overrides, so use a high-priority rule to block a sub-CIDR. **At equal priority deny wins** (independent of rule name/order). No matching rule → **default deny**.

The firewall enforces **per rule**, without merging: each allow rule is a grant (its own destination + port + protocol), each deny rule with a destination/port/protocol is a drop; nftables evaluates from high priority to low, first match wins. So two rules `10.0.0.5:22/tcp` and `10.9.0.0/16:443/tcp` never open `10.9.x.x:22`, and a deny rule remains effective under full tunnel. A deny that lists only a port/protocol (no destination) denies that port to every destination, not everything.
- `protocols` must be one of `tcp, udp, icmp, icmpv6, igmp, gre, esp, ah, sctp, dccp` (stored lowercase) and `dns` is a comma-separated list of IPs; invalid → `400 invalid_rule`.
- `device_posture` is **not supported** (Google issues no posture claims): creating or updating a rule with a non-empty block → `400 invalid_rule` ("device posture is not supported without an IdP that issues it"). Legacy rows still evaluate against `users.device_posture`.
- Changing members/name/deleting a group, disabling/enabling a user, a login, and every minute (time window) all re-apply the firewall of connected peers. Renaming/deleting a group referenced by a rule by name → `409 group_in_use` (fix the rule first). The admin API returns `warnings` when some peers could not be re-applied.

Device posture was removed with the old IdP: the client-sent headers `X-Bastio-Managed`, `X-Bastio-Client-Version`, `X-Bastio-Device-OS` were already ignored and now there is no posture source at all. The admin API `POST /admin/rules` checks CIDR/port/time window/protocols/DNS and rejects posture before saving with `400 invalid_rule`; a broken rule therefore does not break the whole policy system. The `enabled` field is stored exactly as sent (not turned on automatically).

A rule's `ports`/`protocols` are genuinely enforced in nftables (accept rules with `tcp dport`/`ip protocol`), not only part of the policy decision; remote gateways receive these two fields in the `firewall_apply` payload. A rule that specifies `ports` without a `protocol` is interpreted as both tcp and udp.

Adding or removing a rule immediately **re-applies the firewall for every session that has a peer**: the control plane re-evaluates policy using trusted group/posture from the DB, then re-applies on the embedded gateway or enqueues a new `firewall_apply` for remote gateways. No disconnect/reconnect is needed for revoked permissions to take effect (`/policy/stream` only updates routes on the client side).

The firewall renders two tables: `table ip bastio` for IPv4 and `table ip6 bastio` for IPv6, with the same ports/protocols. Each peer also gets an IPv6 address derived from the IPv4 lease using the fixed ULA prefix `fd00:7670:6e00::/64` (`peer.PeerIPv6`, e.g. `10.42.0.2` → `fd00:7670:6e00::a2a:2`); this `/128` address is in the peer's AllowedIPs on the server and gateway agent, and is additionally configured on the client. This way IPv6 is not dropped by WireGuard before reaching nftables. The prefix is a constant (not yet configurable); the Windows client (experimental) only configures IPv4 but still routes `::/0` into the tunnel in full tunnel mode.

## 5. API

Public: `GET /ui/` (admin web UI), `GET /auth/google/start`, `GET /auth/google/callback`, `POST /auth/login`, `POST /token` (refresh grant only), `POST /admin/login`, `POST /sessions`, `GET /sessions/gateways`, `GET /sessions/current`, `DELETE /sessions/current`, `POST /logout` (revokes the token, no need to disconnect), `GET /policy`, `GET /policy/stream?version=N`. `bastio logout` calls this endpoint so the token is invalidated server-side even if it never connected.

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
- dashboard: `GET /admin/dashboard` returns a timestamped snapshot with database-wide user/session/peer/enabled-rule counts and gateway freshness/dead-letter counts. It does not use the capped sessions listing. Gateway heartbeat freshness uses `BASTIO_GATEWAY_STALE_AFTER` (default 2 minutes); an administratively `offline` gateway remains offline.
- users: `GET /admin/users`, `GET /admin/users/{id}`, `PUT /admin/users/{id}` (`{"status":"active"|"disabled"}`)
- groups: `GET|POST /admin/groups`, `GET|PUT|DELETE /admin/groups/{id}`, `GET|PUT /admin/groups/{id}/members`
- rules: `GET|POST /admin/rules`, `GET|PUT /admin/rules/{id}`, `DELETE /admin/rules/{id}`, `POST /admin/policy/test`
- sessions: `GET /admin/sessions` (each row includes `UserEmail`, `UserDisplayName`, `UserStatus`, `IssuedAt`, `ExpiresAt`, `Revoked`, `RevokedAt`, `PeerIP`, `PolicyVersion` and `Peers[]` with each profile's `AssignedIP`, derived `AssignedIPv6`, gateway `GatewayID/Name/Region/Status`, `PublicKey`, and optional `Telemetry {RXBytes, TXBytes, LastHandshakeAt, ObservedAt}`), `POST /admin/sessions/revoke` (idempotent: calling again returns `200 already_revoked`). Telemetry is fail-soft and may be absent or stale after its 90-second Redis TTL. In session details RX/TX are cumulative byte counters from the gateway's perspective (not rates); timestamps include a timezone, and samples missing, invalid, or older than 90 seconds are not presented as current.
- paged sessions UI: `GET /admin/sessions/page?limit=50&q=&state=all&gateway_id=&before=<RFC3339Nano>&before_id=<UUID>`. The cursor is the stable descending `(issued_at,id)` pair; search/state/gateway filters are evaluated across the full dataset before each page limit. `total` and the Active/Expired/Revoked cards are global and independent of filters; `filtered` and `filtered_counts` reflect active filters before pagination. Search covers session/user identity, assigned addresses, derived IPv6 peer addresses, public keys, peer gateway name/region/status, and group name. Each result retains all `Peers[]` profiles. Use `gateway_id=embedded` to select sessions with an embedded peer. Invalid limits, states, gateway IDs or partial/invalid cursors return `400 invalid_request`. The legacy `GET /admin/sessions` JSON array remains unchanged for older clients.
- audit: `GET /admin/audit?action=<action>&actor=<id|email|name>&target=<substring>&from=<RFC3339|YYYY-MM-DD>&to=<RFC3339|YYYY-MM-DD>&before=<event-id>&limit=N` (newest first; `before` loads older pages; a date-only `from` starts at 00:00 UTC and a date-only `to` covers the whole UTC day through 23:59:59.999999999 UTC. The response stays a JSON array of `AuditRow` with `Actor`, `ActorEmail`, `ActorName`, `Action`, `Target`, `Metadata`, `CreatedAt`; `X-Audit-Has-More: true|false` reports whether older matching events exist without a count query.)
- gateway dead letters (read-only): `GET /admin/gateways/{id}/failed-commands?limit=&before=`. The Gateways screen shows a "Failed" column (red badge when >0, click to see id/type/target/error/created/failed, paginated with "Load more"); the raw payload is not shown; there is no retry/delete yet. Details in `docs/gateways.md`
- gateways: `GET /admin/gateways` (includes `HealthStatus`: `online`, `stale` or sticky admin-set `offline`, using `BASTIO_GATEWAY_STALE_AFTER`), `PUT /admin/gateways/{id}` (`{"auto_connect":true|false}`, audited as `gateway.auto_connect`), `DELETE /admin/gateways/{id}` (returns `409 gateway_has_peers` if the gateway still has peers). The Gateways screen has an "Auto connect" toggle; agent re-registration never changes the flag.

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

- The gateway data plane only supports the Linux kernel WireGuard + nftables; the macOS client uses `wireguard-go`. The root-owned `/run/bastio` teardown record and the sudo-to-root ownership boundary are Linux-only; macOS/Windows run per-user and keep the previous teardown path.
- The sudo path checks that the config path resolves inside the user's home before writing, but a user racing a parent symlink between that check and an open is not fully closed with `openat`/`dirfd` yet (accepted residual; the privileged teardown record is root-only and unaffected).
- Realtime revocation pushed down to the client is only via the `/policy/stream` long-poll (30s); there is no instant WebSocket push yet. See [gateways.md](gateways.md) and [ha.md](ha.md) for the multi-gateway/region and control plane HA.
- Admin access uses a Google login (`context=ui`) + a short-lived JWT; before production you still need JWT secret management and appropriate UI hardening/TLS termination (see `docs/ha.md`).
