# End-to-end tests

Five scripts run the real control plane (`bastiod`), a simulated IdP (`fakeidp`), and a real PostgreSQL
and Redis. The first three scripts use the `--dry-run` client, so they do not change the network of
the machine running the tests, and every API, DB, Redis and gateway agent call is real.
The fourth script (`dataplane.sh`) runs the real data plane in a network namespace.
The fifth script (`vm/dataplane-vm.sh`) runs the real data plane in the kernel of a
KVM virtual machine with hardware virtualization (see the dedicated section below).

E2E does not share state with the dev control plane: it uses a separate PostgreSQL DB
`bastio_e2e` (set `BASTIO_E2E_DB_NAME` to change it), Redis DB index `2` (`BASTIO_REDIS_DB`), and
`main.sh` uses port `18083` (`gateway.sh` 18081, `ha.sh` 18082). The scripts create the
DB themselves and leave the compose services running when they finish, so E2E can run while the
dev environment is still open at `:18080` / DB `bastio` / Redis DB `0`. The
`BASTIO_E2E_EXTERNAL=1` mode honors the `BASTIO_DATABASE_URL` and `BASTIO_REDIS_DB` values passed
in (use a separate DB/service in CI).

```bash
bash e2e/main.sh       # Google login -> policy -> connect -> push -> revoke -> rotation/reuse
bash e2e/gateway.sh    # multi-gateway: auto_connect/explicit selection, destination profiles, ack
bash e2e/ha.sh         # readiness + background reaper on really expired sessions
sudo bash e2e/dataplane.sh  # real WireGuard + nftables (needs CAP_NET_ADMIN)
bash e2e/vm/dataplane-vm.sh # real WireGuard + nftables in a KVM VM (needs /dev/kvm)
```

The PostgreSQL store test `TestGatewayDeletePeerInsertRace` deterministically exercises both lock
orders of gateway deletion versus peer insertion, asserting either the insert fails after deletion
or deletion returns `gateway_has_peers` while retaining the peer's `gateway_id`. Run it with the
dedicated database configuration described below; the full E2E scripts are not needed for this race.

User disable/revoke atomicity is covered by focused API/auth tests and a gated real-PostgreSQL
auth test, not by a separate E2E script: the transaction locks the user before selecting active
sessions, sets disabled and revokes those sessions together, while session creation takes the same
lock. The PostgreSQL regression races session creation against disable and asserts no unrevoked
session remains when disabled. A teardown failure after commit is covered by API cleanup-warning
tests; the peer row/lease is preserved by the shared cleanup ordering and the existing PostgreSQL
reaper retry test. Re-enable does not restore revoked tokens. See the coverage matrix below and
`AGENTS.md` invariant 12. These checks do not replace `main.sh`, `ha.sh`, or data-plane E2E.
`internal/auth/pg_test.go` also uses a test-only channel barrier (no sleeps) to verify refresh
against disable/re-enable in both orderings, including that Redis-issued tokens cannot validate
or refresh a revoked session.

## Admin API in E2E

There is no shared admin token. Every script obtains an admin JWT through the helper
`e2e_admin_token` in `e2e/lib.sh`. It drives the browser half with
`e2e_login_code <api> alice ui`: `GET /auth/google/start?context=ui` → follow the
redirect to `fakeidp` (which immediately redirects back with a code) → call
`/auth/google/callback` and read the `login_code` from the `/ui/` redirect → post
`{"login_code": ...}` to `POST /admin/login`. The JWT is cached in
`$E2E_BIN/admin.jwt` (together with the API URL), so each script logs in only once
even if the helper is called from many subshells; call `e2e_admin_token_forget`
after `e2e_truncate` because the users/DB were just wiped.

`e2e_login` does the same for the CLI (`context=cli`) and runs
`bastio login --code <code>`, so every scenario exercises the real paste-back path.
`e2e_bastio_access_token` redeems a CLI code directly (no CLI state) for API-level
assertions. `e2e_seed_engineering` creates the local `engineering` group and assigns
alice: Google logins create users with **no groups** (default deny), and the
assignment must survive later logins. Alice's email is in
`BASTIO_ADMIN_EMAILS=alice@example.com`; bob (`bob@example.com`) is not, which is
what the admin 403 assertion uses. Dev mode automatically uses a fixed JWT secret;
`dataplane.sh` runs the real control plane, so it sets a random
`BASTIO_ADMIN_JWT_SECRET` itself.

`fakeidp` signs real RS256 ID tokens, verifies the client id/secret, redirect URI,
state and PKCE S256, and burns a code on the first exchange. `?user=alice|bob`
selects the identity; without it the default is alice on localhost and bob when the
fake IdP is public. When `BASTIO_FAKEIDP_PUBLIC_URL` points at a public host it
requires `BASTIO_FAKEIDP_APPROVE_SECRET` (header or basic-auth password) on
`/authorize`. Localhost, private IPs and single-label names need no secret, so the
dataplane netns works. Regressions are in `cmd/fakeidp/main_test.go`
(`TestAuthorizeValidatesRequest`, `TestTokenRejectsBadSecretPKCEAndReplay`,
`TestStartupRefusesPublicWithoutSecret`, `TestPublicDefaultUserIsNotAdmin`,
`TestCodesAreRandomAndGuessingFails`, `TestJWKSContainsSigningKey`).

With `BASTIO_E2E_EXTERNAL=1` the helpers only call the API at the URL passed in and
do not start an IdP themselves; `e2e_start_fakeidp` only spawns `fakeidp` if no
process is listening on `:8089` yet (it reuses an existing CI IdP if there is one).

## Test VM (network namespace): `dataplane.sh`

The environment originally had `/dev/kvm` but no qemu/VirtualBox, so the "virtual machine"
here is a network namespace, the mechanism `AGENTS.md` recommends for testing the data
plane. The script sets up:

- a bridge `dp-br` on the host + two namespaces `dp-gw` / `dp-cli` connected by veth;
- TCP/UDP resource servers on a dummy interface of the host (using high ports to
  avoid Docker's DNAT for 80/443/53/8080);
- a real `wg0` in `dp-gw`, with `bastiod` running without `BASTIO_DEV_MODE`, using real
  `wgctrl` + `nft -f -`;
- a real tunnel in `dp-cli` built by `e2e/dataplane/wgclient` (it shares the
  `netlink`/`wgctrl` libraries with production, so no `wg` config file is needed).

Scenario: Google login → allow rule for TCP 44443/UDP 40053 to `10.10.0.0/24`
→ `POST /sessions` → handshake → allowed TCP/UDP pass (PASS), other ports, other
UDP, ICMP and destinations outside the policy are blocked (even when the route is forced through the tunnel) → disconnect
removes the peer/rule/lease. Requires `root`, `wg`, `nft`, `ip` and the `wireguard` module.

Additional parts: two rules with separate destinations+ports (`10.10.0.0/24:44443,40053` and
`10.30.0.0/24:48080`) do not open ports across each other; restart bastiod (kill, `nft flush ruleset`, add a
fake peer to `wg0`, start again) → the rules of live clients are rebuilt from the DB, peers without a row are removed,
`iifname "wg0" drop` is present, and a second client connecting after the restart does not make the first client lose its rules;
full tunnel + a high-priority deny rule for `10.20.0.0/16` → that CIDR is dropped, other destinations are reachable. The compose
Postgres/Redis are published only on `127.0.0.1` (the namespace cannot reach them), so the script runs
`e2e/dataplane/tcpfwd.py` to forward the bridge address `10.99.0.1` to them; the client runs with
`BASTIO_ALLOW_INSECURE_HTTP=1` (API URL `http://10.99.0.10`) and bastiod with
`BASTIO_OIDC_ALLOW_INSECURE_ISSUER=1` (issuer `http://10.99.0.1:8089`, a private host).

This scenario caught a real bug: the nftables ruleset started with
`delete table ip bastio`, which fails on the first apply on a fresh host (the table
does not exist yet). The ruleset therefore starts with `destroy table ip bastio` (idempotent); the regression
assertions are in `internal/peer/peer_test.go` and in the real connect flow here.

By default the script brings up `deploy/docker-compose.yml` itself. To use existing services
(for example GitHub Actions), set:

```bash
export BASTIO_E2E_EXTERNAL=1
export BASTIO_DATABASE_URL='postgres://bastio:bastio@localhost:5432/bastio_e2e?sslmode=disable'
export BASTIO_REDIS_ADDR=localhost:6379
export BASTIO_REDIS_DB=2    # matches the default E2E index; change it if the existing service uses this index
```

CI runs the three unprivileged scripts in the `e2e` job (a 3-suite matrix) and
`dataplane.sh` in a separate job `e2e-dataplane` (run with `sudo`, with
`wireguard-tools`/`nftables` preinstalled and the `wireguard` module). External mode needs the `psql` and
`redis-cli` clients on the runner. See `.github/workflows/ci.yml`.

## Real KVM virtual machine: `e2e/vm/dataplane-vm.sh`

This script complements `dataplane.sh` and uses real hardware virtualization
(`qemu-system-x86_64 -accel kvm -cpu host`) to show the data plane runs in the
VM's kernel, not the host kernel. The Alpine guest boots from an initramfs in RAM
(no disk image needed), sets up 3 netns `vcli/vgw/vres` itself, with a real WireGuard tunnel
and real nftables (with `counter` so kernel counters can be read as evidence). The scenario
covers handshake, destination/port/protocol enforcement (TCP/UDP/ICMP), policy changes without
reconnecting, IPv6 (`table ip6 bastio`) and peer removal. The host only reads the serial console to
assert KVM (dmesg `Hypervisor detected: KVM`, `-cpu host`, kernel different from the host),
count PASS/FAIL, and clean up the workdir `/tmp/opencode/bastio-vm`.

```bash
bash e2e/vm/dataplane-vm.sh
# BASTIO_VM_KEEP=1 keeps the log; BASTIO_VM_MEM=1024, BASTIO_VM_TIMEOUT=420, BASTIO_VM_ALPINE=v3.24
```

Requirements: Linux x86_64 with `/dev/kvm` r/w, `qemu-system-x86_64`, `cpio`, `gzip`,
`tar`, `curl`, `python3`, `timeout`, HTTPS to `dl-cdn.alpine...` (the first run downloads
~120 MiB of packages), ~1 GiB RAM. The script does not touch the project's Postgres/Redis/ports. The script
runs in CI only when the runner exposes `/dev/kvm` (the `e2e-vm` job enables it through a udev rule and
reports a skip notice when it is still missing, never a pass); otherwise it is a local verification run. Sample output: `=== summary: 46 passed, 0 failed ===` +
`ALL VM DATA-PLANE CHECKS PASSED`, exit code 0.

## Covered scope

| Flow | Where it is checked |
|---|---|
| Google login (browser code + `bastio login --code`), `whoami`, `status` | `main.sh` |
| Admin rules, allow/deny policy, `admin/policy/test` | `main.sh` |
| Server rejects a second `POST /sessions` for the same session (no peer/lease leak) | `main.sh` |
| `bastio status --json` | `main.sh` |
| Admin UI at `/ui/` returns HTML; `/admin/users` without a Bearer returns 401; a user outside `BASTIO_ADMIN_EMAILS` is denied an admin JWT (403) | `main.sh` |
| Dashboard is JWT-protected; aggregate response separates active sessions from peer rows and reports fresh, stale, admin-offline gateways and failed commands | `internal/api/dashboard_test.go`, `internal/store/dashboard_test.go`; `node web/admin/scripts/smoke-dashboard.mjs` |
| Sessions paging: >500 rows, stable timestamp/ID ties, no duplicates/misses, historical IPv4/derived-IPv6 and gateway search, server filters/counts before limit, embedded/remote filters, all peer profiles retained, invalid inputs rejected, legacy array retained | `internal/store/admin_reads_pg_test.go` (`TestSessionsPagePGKeysetFiltersAndProfiles`), `internal/api/dashboard_test.go` |
| Rate limit on `/auth/google/start` returns 429 on flood | `main.sh` |
| Malformed rules rejected, `enabled:false` kept | `main.sh` |
| A `device_posture` rule is rejected with `400 invalid_rule`; client posture headers change nothing | `main.sh`, `hardening_test.go` |
| Policy version pushed via `/policy/stream` | `main.sh` |
| Connecting twice: `connect` replaces the old session first (server-side `409` still blocks a raw second `POST /sessions`); full tunnel has a default route | `main.sh` |
| Disconnect and admin revoke (repeating still returns 200) invalidate the token | `main.sh` |
| Refresh rotation + reuse detection | `main.sh` |
| Failed connect rolls back the peer; logout while connected cleans up the peer | `main.sh` |
| Logout after the session was revoked still tears down the local tunnel; `login` is rejected while a peer exists | `main.sh` + unit `cmd/bastio/hardening_test.go` |
| Teardown independent of the token, full tunnel rollback restores the default route, interface from the server is not trusted, DNS/Address/interface validation, atomic state/0600/no lost update | unit `cmd/bastio/hardening_test.go`, `internal/tunnel/hardening_test.go` |
| Audit, `/healthz`, `/readyz` | `main.sh`, `ha.sh` |
| Admin: changing a rule (`PUT /admin/rules/{id}`) keeps `enabled` when omitted + audit action | `main.sh`, `hardening_test.go` |
| Login audit: successful and selected rejected CLI/UI code exchanges, fixed metadata, verified versus unknown actor, audit-write failure best-effort; no duplicate callback event | API `internal/api/server_test.go`, `adminauth_test.go`; PG outcome filter `internal/store/admin_reads_pg_test.go` |
| Admin: group create/update, local membership survives the Google login | `main.sh`, `policy_store_test.go`, `internal/auth/pg_test.go` |
| Admin UI source contract: rules use the group name as subject, creating a group refreshes the list, legacy `source=idp` groups stay read-only, no Vietnamese left in code | `main.sh` |
| Admin: a disabled user cannot get an admin JWT; an old admin JWT is blocked immediately; legacy `source=idp` groups stay read-only; no `source=idp` group can be created | `hardening_test.go` |
| Admin: disabling a user revokes sessions + removes peers, blocks `POST /sessions` with 403 | `main.sh`, `hardening_test.go` |
| Disable transaction: concurrent session creation is serialized with disabling; active sessions are revoked atomically, re-enable does not revive old access tokens; transaction failure does not report success | real PostgreSQL `internal/auth/pg_test.go:48` (`TestDisableRevokesSessionsAndSerializesConcurrentCreation`), unit `internal/auth/auth_test.go:766` (`TestDisableThenReenableDoesNotReviveOldAccessToken`), API `internal/api/adminauth_test.go:319` (`TestDisableTransactionFailureIsNotNotFound`) |
| Refresh/disable/re-enable race: disable commits before refresh extends → refresh fails; refresh completes before disable → old and rotated access/refresh tokens fail after re-enable | real PostgreSQL + Redis `internal/auth/pg_test.go:64` (`TestRefreshDisableReenableOrdering`, deterministic channel barrier, no sleep) |
| Disabled user login/session creation returns 403 `user_disabled`; disabled admin JWT returns 403 `user_disabled`; missing/invalid admin JWT remains 401 | `internal/auth/auth_test.go:735` (`TestDisabledUserGetsNoSession`), `internal/api/hardening_test.go:1068` (`TestAdminLoginRejectsDisabledUser`), `:1081` (`TestAdminJWTFromDisabledUserIsRejected`), `:1153` (`TestCreateSessionRejectsDisabledUser`); missing/invalid credentials 401: `internal/api/adminauth_test.go:206` (`TestAdminEndpointsRejectForgedAndExpiredJWT`) |
| Admin revoke cleans up the peer immediately (embedded lease + gateway queue) | `main.sh`, `hardening_test.go` |
| Gateway register/bootstrap recovery, region preference, round-robin, ack | `gateway.sh` |
| Gateway declares `destinations` (CIDR validated at register, stored in DB + shown via the admin API); invalid CIDR rejected | `gateway.sh` |
| `auto_connect`: default off, admin-only PUT toggle, `GET /admin/gateways` returns it, audit `gateway.auto_connect`, identity re-registration keeps it | `gateway.sh` + unit `internal/api/selection_test.go`, `internal/store/gateway_store_test.go`, PG `gateway_pg_test.go` |
| `GET /sessions/gateways`: only policy-reachable gateways + embedded remainder, `covered` CIDRs, `selection:true`, unauthenticated 401, out-of-policy gateway never listed | `gateway.sh` + unit `internal/api/selection_test.go` |
| Automatic selection: only auto_connect gateways + the embedded remainder; unselected destinations dropped, not embedded | `gateway.sh` + unit `internal/api/selection_test.go` |
| Explicit selection: 1 or 2 gateways, exact AllowedIPs, no implicit embedded, unknown name 400 `unknown_gateway`, outside policy 403 `gateway_not_allowed` | `gateway.sh` + unit `internal/api/selection_test.go` |
| No auto gateway serving every destination → 409 `no_auto_gateway` with the `bastio gateways` / `--gateway` hint | `gateway.sh` + unit `internal/api/selection_test.go` |
| Full tunnel stays one profile: auto choice among auto_connect gateways, or exactly one selected gateway | `gateway.sh` + unit `internal/api/selection_test.go` |
| Three gateways with mixed auto_connect: one session has the selected/auto profiles + embedded only for undeclared CIDRs, endpoint/AllowedIPs correct, flat fields = profile 0 | `gateway.sh` |
| One peer per `(session_id, gateway_id)`: one peer/lease per selected profile, cleanup releases all of them | `gateway.sh` |
| Disconnect/admin revoke releases all leases and enqueues `peer_remove`/`firewall_remove` to all selected gateways | `gateway.sh` |
| `connect --gateway` (repeatable/comma) sends the selection; connecting A then B replaces A so only B's peer/lease remain (no new login) | `gateway.sh` + unit `cmd/bastio/main_test.go` |
| Admin offline is not overwritten by heartbeat; deleting a gateway that still has peers is rejected | `gateway.sh` |
| A gateway cannot ack another gateway's command; a failed apply is not acked | `gateway.sh` |
| Rule `ports`/`protocols` go into the `firewall_apply` payload | `gateway.sh` |
| `peer_id` in `peer_add` and `/gateway/state`, 530 telemetry samples split into <=256 batches including after failure, Redis TTL/ownership and missing/reused IDs | `gateway.sh`, `cmd/bastiogw/main_test.go`, `internal/api/telemetry_test.go` |
| Changing a rule re-enqueues `firewall_apply` for active peers (no reconnect needed) | `gateway.sh` |
| Enqueue `peer_add`/`firewall_apply`/`peer_remove`, embedded remainder | `gateway.sh` |
| Reaper revokes expired sessions and removes peers | `ha.sh` |
| Real WireGuard handshake, peer registered on the gateway | `dataplane.sh` |
| Live nftables enforces port/protocol/destination (TCP, UDP, ICMP) | `dataplane.sh` |
| First nftables apply on a fresh host (`destroy table`) | `dataplane.sh`, `internal/peer/peer_test.go` |
| Changing a rule re-applies nft for active peers (ports/protocols change, no reconnect) | `dataplane.sh`, `internal/api/hardening_test.go` |
| Live full tunnel: default route through the tunnel, route to the endpoint kept, nft for all IPv4 destinations | `dataplane.sh`, `internal/peer/peer_test.go` |
| IPv6 split into `table ip6 bastio` (set `ipv6_addr`, `ip6 saddr`) | `internal/peer/peer_test.go`, `dataplane.sh` |
| Peer IPv6 derived from the IPv4 lease, carried in `peer_add.AllowedIPs` | `gateway.sh`, `dataplane.sh` |
| Full tunnel: IPv6 traffic through the tunnel is blocked by the ip6 table on disallowed ports | `dataplane.sh` |
| Real disconnect removes the peer + nft rule + lease | `dataplane.sh` |
| Client DNS goes through `resolvectl` only when systemd-resolved is in the same netns; different netns/no resolved/undetermined → skipped + stderr warning + hint, connect still OK; teardown does not revert when it was skipped. Confirmed manually in a real `ip netns`: the host's `resolvectl status` is unchanged | unit `internal/tunnel/dns_netns_test.go` (fake runner, simulated netns) |
| Admin UI: CSP/nosniff/X-Frame-Options/Referrer-Policy, missing asset → 404; the Login bundle starts the Google flow, redeems `login_code`, strips it from the URL, has no `/device/code`, and ships self-contained assets (no inline scripts or remote URLs/fonts) | `main.sh` (grep source) + unit `internal/api/ui_test.go` |
| Client sudo/system install: a real root `bastio connect` with `SUDO_USER`/`SUDO_UID`/`SUDO_GID` ignores an evil `XDG_CONFIG_HOME`, uses the invoking user's config, writes user-owned state/key/conf plus a root-owned `/run/bastio/<uid>/session.json`, `bastio login` under sudo is refused, non-root disconnect fails while the tunnel is up, tampered state (eth0/fake gateway) is refused without deleting a link or route, and root verified teardown removes the device/session | `dataplane.sh` (throwaway user) + unit `cmd/bastio/sudo_unix_test.go`, `cmd/bastio/privstate_test.go`, `internal/invoker`, `internal/keychain/keychain_test.go` |
| Client installer (`scripts/install-client.sh`): requires root (sudo hint), detects os/arch, latest/pinned release URL, SHA-256 verified, symlink/hardlink/traversal archive rejected, `..` version rejected, sandbox prefix (never the real `/usr/local`), no config/token written; release workflow publishes the script + `.sha256` | `make test-install-client` (34 assertions, sandbox, stub curl) |
| `bastio update` on a system install: as the user it fails before downloading with `hint: run 'sudo bastio update'`; `--check` stays available; as root the replacement keeps owner+mode | unit `cmd/bastio/update_test.go` |
| Installer (`scripts/install.sh`): Google client id/secret + admin emails written to the 0600 `.env`, redirect URI printed, no admin group/issuer/device prompt, rerun keeps DSN/`POSTGRES_PASSWORD`/OIDC secret/allowlist, inherited `BASTIO_DEV_MODE` dropped, dev mode needs `--dev`+confirmation, weak secret/`DevAdminJWTSecret` rejected, Docker compose has `/data` + `BASTIO_EMBEDDED_DATAPLANE=0` + `127.0.0.1` bind, nginx `/auth/` + `/readyz` proxy, tarball symlink rejected, `--mode=bogus`, binary needs external DB/Redis and migrates with the service env, `--trial` is Docker-only and adds fakeidp + `/fakeidp/` + the 0600 approve token | `make test-install` (117 assertions, sandbox, stub docker/systemctl/curl/bastiod) |
| `BASTIO_EMBEDDED_DATAPLANE=0`: on by default, turned off via env, still runs `ValidateProduction`; embedded plan rejected with `503 no_gateway` | unit `internal/config/embedded_test.go`, `internal/api/embedded_test.go` |
| Firewall rendered per rule (priority descending, deny before allow when equal, no flat merging): ssh/web rules do not open ports across each other; deny still takes effect under full tunnel | unit `internal/policy/grants_test.go`, `internal/peer/firewall_grants_test.go`; live `dataplane.sh` (rule A `10.10/24:44443` + rule B `10.30/24:48080` → 48080 to A and 44443 to B are dropped; full tunnel + deny `10.20/16` → that CIDR is dropped, other destinations reachable) |
| Ruleset always has `iifname "<iface>" drop` (even with 0 clients); `Sync` replaces all clients; `RemoveOwned` skips a stale owner | unit `internal/peer/firewall_grants_test.go`; `dataplane.sh` |
| Resync on startup: bastiod restart + `nft flush` → live clients are still filtered, WireGuard peers without a row are removed, a second client connecting after the restart does not remove the first client's rules | `dataplane.sh` (section "restart resync") + unit `internal/api/maintenance_test.go` (`SyncEmbedded`) |
| `GET /gateway/state`: peers + per-rule policy of exactly that gateway, wrong/missing token → 401, gateways do not see each other's peers | `gateway.sh` + unit `maintenance_test.go`; agent `desiredState`/`applyState` in `cmd/bastiogw/main_test.go` |
| `firewall_apply` payload `{ip, public_key, grants, denies, v:2}`; agent rejects a missing `v` | `gateway.sh` + unit `cmd/bastiogw/main_test.go` (`TestFirewallPayloadVersionRequired`) |
| Rule with `protocols:["any"]` or `dns` containing a newline gets `400 invalid_rule` (create + PUT); protocol lowercased on save | `main.sh` + unit `internal/policy/grants_test.go`, `internal/api/maintenance_test.go` |
| A deny with only ports is not deny-all; at equal priority deny wins | unit `internal/policy/grants_test.go` |
| Peer/lease lifecycle: two parallel `POST /sessions` with the same token+key → one 200 + one 409, one row, one lease; another session using an existing key → `409 public_key_in_use` without touching the old peer; `redis DEL` of a live peer's lease → the next connect does not 500, gets a different IP, the lease is repaired for the row owner | `main.sh` (section "peer lifecycle") + unit `internal/api/lifecycle_test.go` |
| Cleanup order: tear down data plane → delete row → release lease by owner; a teardown failure keeps row+lease; a second release does nothing; `firewall_remove` carries the owner key | unit `internal/api/lifecycle_test.go`, `internal/peer/ipam_owner_test.go` |
| Reaper with two replicas: each peer cleaned up/released exactly once; a failed cleanup keeps the row; `(public_key, gateway)` unique, `DeletePeers` by session | PG test `internal/store/reaper_pg_test.go` (needs `BASTIO_TEST_PG_URL`, see below) + `ha.sh` (two replicas, lease released) |
| Disable cleanup failure: committed revocation is reported with a warning; peer cleanup is retryable and teardown failure retains peer row/lease for the regular reaper retry (no rollback/reopening access) | API `internal/api/adminauth_test.go:305` (`TestDisableUserWarnsOnCleanupFailure`) + PG `internal/store/reaper_pg_test.go` (`TestReaperKeepsRowWhenCleanupFails`) |
| Maintenance: the lease of a live peer is recreated automatically (Redis lost), time windows opening/closing are applied periodically, push only when the digest changes | `ha.sh`, unit `internal/api/maintenance_test.go` (`TestPeriodicReconcileAppliesTimeWindow`, `TestReconcileEnqueuesOnlyChangedGatewayPeers`) |
| Changing members/renaming/deleting a group, disabling/enabling a user, and login re-apply the firewall; renaming/deleting a group referenced by a rule → `409 group_in_use`; the (user) `policy_version` changes when membership changes | `gateway.sh` (a peer via a gateway gets an empty `firewall_apply` when removed from the group) + unit `maintenance_test.go` (`TestGroupMutationsReconcile`, `TestStreamVersionChangesOnMembership`) |
| Gateway queue: dead letter (`nack`) after 5 attempts, later commands are still delivered, the nacked command leaves `/gateway/commands`; a later command for the same target is held back when an earlier one fails | `gateway.sh` + unit `cmd/bastiogw/main_test.go` (`TestPoisonCommandsDoNotWedgeQueue`, `TestNackAttemptsReportsRealTally`; real attempts = 5 and validated 1..1000 in `gateway.sh`, `TestNackRecordsReportedAttempts`, `TestPlanBatchHoldsLaterCommandsForFailedTarget`) + PG test `gateway_pg_test.go` |
| Bootstrap token cannot take over an online gateway (409); admin arm → rebind with the same public key; a different key is still 409; single use; stale → rebind without admin | `gateway.sh` + PG test `internal/store/gateway_pg_test.go` |
| `/gateway/register` validates interface/endpoint/public_key/name | `gateway.sh` + unit `maintenance_test.go` |
| Auth: refresh extends the session (capped by the family), unknown token ≠ reuse, reuse calls the peer cleanup hook, `Revoke` ignores a rotated access token, a disabled user cannot log in/refresh, internal errors are not exposed to the client | unit `internal/auth/lifecycle_test.go`, `internal/api/lifecycle_test.go` |
| Admin: the user's email leaves `BASTIO_ADMIN_EMAILS` → old JWT gets `403 admin_forbidden`; login code context is enforced (a CLI code cannot mint an admin JWT); `UpsertUser` only refreshes the profile | unit `internal/api/lifecycle_test.go`; PG test `internal/auth/pg_test.go` |
| Production config: OIDC issuer/endpoint must be https (escape hatch `BASTIO_OIDC_ALLOW_INSECURE_ISSUER` only for non-public hosts), bootstrap token ≥32 characters, `BASTIO_ADMIN_TTL` ≤ 12h | unit `internal/config/config_test.go` |
| Rate limit behind a proxy: `BASTIO_TRUSTED_PROXIES`, X-Forwarded-For trusted only from a trusted proxy, IPv6 /64, `/gateway/register` + `/logout` are scoped; two clients behind the same proxy are counted separately, the second replica shares the Redis counter | unit `internal/api/ratelimit_test.go`, `ha.sh` |
| `POST /logout` with a refresh token (CLI) still cleans up the session's peers (the session is found from either token type) | unit `internal/api/lifecycle_test.go` (`TestLogoutWithRefreshTokenStillCleansPeers`), `internal/auth/lifecycle_test.go` (`TestSessionForToken`) |
| A disabled user can finish the Google flow but cannot redeem the login code (`403 user_disabled`, no session created); the connect-time check is kept as defense in depth | `main.sh` + unit `internal/auth/lifecycle_test.go`, `hardening_test.go` |
| Guest boots with KVM, kernel/cpu differ from the host, WireGuard crypto in the guest | `vm/dataplane-vm.sh` |
| nftables enforces in the guest kernel (TCP/UDP/ICMP, policy change, IPv6, counters) using the ruleset generated by the production renderer (`e2e/dataplane/fwrender` baked into the initramfs, not a hand-copied ruleset); restart with an "empty client list" still drops the VPN interface | `vm/dataplane-vm.sh` |

## Tests that need PostgreSQL (gated)

Some regression tests need a real Postgres (advisory locks, `DELETE ... RETURNING`, unique index) and
are skipped when `BASTIO_TEST_PG_URL` is not set, so `go test ./...` stays hermetic. Each test creates a
temporary database `bastio_test_<ns>` and then `DROP`s it, and it does not touch `bastio`/`bastio_e2e`:

```bash
BASTIO_TEST_PG_URL='postgres://bastio:bastio@localhost:5432/postgres?sslmode=disable' \
  go test -count=1 ./internal/store ./internal/auth
```

CI has a `go-pg` job (service `postgres:16` + healthcheck, `.github/workflows/ci.yml`) that runs
`scripts/test-pg.sh`: it sets `BASTIO_TEST_PG_REQUIRED=1` (missing `BASTIO_TEST_PG_URL` → the test FAILs instead of
skipping; `TestPGGate` in both packages locks this behavior), `go test -race -count=1 -v ./internal/store ./internal/auth`,
then fails if there is any `--- SKIP`. Migrations are run by the tests themselves (`store.Migrate` on the temporary DB); Redis is not needed
(miniredis). To run the same thing locally: `BASTIO_TEST_PG_URL='postgres://bastio:bastio@localhost:5432/bastio_citest?sslmode=disable' bash scripts/test-pg.sh`
(create `bastio_citest` first, drop it afterwards).

## Not covered (needs a special environment)

- A VM with a disk / full distro install, nested virtualization: the guest of
  `vm/dataplane-vm.sh` runs an initramfs in RAM and only tests the data plane; the control
  plane, Windows/macOS clients and nested virt are not part of the VM test.
- Windows/macOS client runtime (experimental): can only be cross-compiled on Linux CI;
  DPAPI, Keychain, wireguard-go/wintun, `netsh`/`networksetup` need to run on the
  corresponding machine. Unit tests only cover the command builders (`internal/tunnel/hardening_test.go`:
  Windows full tunnel IPv6 route, `RenderWG`, macOS teardown, gateway parser) and the quoting of
  `security -i` (`internal/keychain`).
- Restoring the full tunnel default route with a hostname endpoint in a netns:
  `TestRestoreDefaultWithHostnameEndpoint` runs with a fake `ip`; there is no
  `e2e/dataplane.sh` assertion yet (it needs an `/etc/hosts` entry in the netns).
- Installer running real Docker / real nginx: `make test-install` uses a stub `docker`;
  nginx `/readyz` (both `deploy/ha-nginx.conf` and the nginx generated by the installer) is only checked statically
  (`proxy_pass`, no `return 200`); no real replica was stopped to see `/readyz` ≠ 200 through nginx.
  There is no test yet that runs `bastiod` with `BASTIO_EMBEDDED_DATAPLANE=0` end-to-end (only unit + dry check).
- Real desktop keyring under root: `sudo bastio connect` uses the 0600 file fallback by default; the
  `secret-tool`/macOS Keychain path is unit-tested (including the fallback), but E2E runs headless.
  The client installer sandbox never writes the real `/usr/local`; the root-owned install mode is
  only verified as file ownership/mode in that sandbox.
- Rate limit through real nginx: `ha.sh` simulates the proxy with `X-Forwarded-For` from a trusted loopback; the nginx
  config (`X-Forwarded-For $remote_addr`) is only checked statically, there is no nginx container in E2E yet.
- Dead letter in the admin UI: the API returns `FailedCommands`, but the Gateways page does not show that column yet.
- bastiogw resync on real WireGuard: `gateway.sh` runs the agent with `BASTIO_GW_DRY_RUN=1` (FakeManager + noop firewall);
  real firewall/peer resync is covered for embedded (`dataplane.sh`) and for the renderer in the guest kernel
  (`vm/dataplane-vm.sh`), but there is no scenario that restarts a real `bastiogw` yet.
- Real Google: E2E uses `fakeidp`, a mock OIDC provider that speaks the same
  authorization-code + PKCE + RS256 ID-token flow, by design.
- Forwarding/route/SNAT on the gateway host: `bastiogw` only renders the nftables firewall;
  E2E runs the gateway with `BASTIO_GW_DRY_RUN=1`, so it does not prove `ip_forward`, return
  routes or masquerade; those belong to the gateway machine's configuration.
- Data plane for multiple profiles at once: there is no script yet that sets up multiple real
  WireGuard tunnels in a netns/VM for one session; profiles are verified at the
  control plane level (API + peer/lease + gateway commands), and the single data plane is in
  `dataplane.sh` and `vm/dataplane-vm.sh`.
