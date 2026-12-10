# Deployment guide

This document takes the system from the repo to a running service: it covers preparing
infrastructure, configuring `bastiod`, the IdP, gateways, clients and the admin
UI, and verifying everything before going live. It complements
[`docs/operations.md`](operations.md) (operations/API),
[`docs/gateways.md`](gateways.md) (multi-gateway) and [`docs/ha.md`](ha.md) (HA).

> **Scope**: `deploy/docker-compose.yml` and `deploy/docker-compose.ha.yml` are
> examples. They run the control plane; they do not replace TLS termination,
> managed PG/Redis, secrets rotation or a real gateway fleet. `BASTIO_DEV_MODE=1`
> only fakes the data plane, so never use it for production traffic.

## 1. Deployment architecture

```
 Admin browser ── /ui/ ─────────────┐
 Bastio clients ── /auth/*,/token    │
               /sessions,/policy/stream
                                    ▼
                     bastiod (stateless, 1..N replicas)
                       │        │        │
          ┌────────────┘        │        └────────────┐
          ▼                     ▼                     ▼
    PostgreSQL              Redis              Google (OIDC issuer)
    users, groups,          login state,       authorization code + PKCE,
    rules, sessions,        token index,       RS256 ID tokens, JWKS
    peers, leases,          IP leases,
    gateway_commands,       rate limits
    audit_events
          │
          └── gateway_commands ──► bastiogw agent (one per target gateway)
                                   WireGuard + nftables on that host
```

- **Control plane** (`bastiod`): holds no state in-process; all state lives in Postgres
  and Redis, so running several replicas needs no sticky sessions.
- **Embedded gateway**: runs inside the `bastiod` process and needs a Linux host with
  `wg` + `nft` + `CAP_NET_ADMIN`. It receives every destination that no remote
  gateway declares.
- **Remote gateway** (`bastiogw`): receives commands via the `gateway_commands` table and applies
  them with `wgctrl` + nftables on the machine it runs on. Each session has one
  peer/lease per gateway serving that destination.
- **Admin UI**: static assets embedded in `bastiod`, served at `/ui/` (not under
  `/admin/*`, to avoid the rate limit). **Sign in with Google** starts
  `/auth/google/start?context=ui`; the callback redirects to
  `/ui/?login_code=…`, the UI redeems the code at `/admin/login` for a
  short-lived admin JWT and strips the parameter from the address bar.

## 2. Prerequisites

| Component | Requirement |
| --- | --- |
| Build | Go 1.27+, Docker + Compose v2. Node is only needed when editing the UI (`make build-ui`); `web/admin/dist` is committed. |
| PostgreSQL | 16+ (migrations run automatically, with an advisory lock). Use managed/multi-AZ in production. |
| Redis | 7+; OIDC login state, one-time codes, token index, IP leases and rate limits. Enable persistence. |
| IdP | **Google** OAuth client of type Web application (client id + secret, redirect URI `{public_url}/auth/google/callback`). Personal Gmail is allowed. |
| TLS | `server.public_url` must be HTTPS; either a cert/key for `bastiod`, or a trusted TLS-terminating proxy (`BASTIO_TLS_UPSTREAM=1`). |
| Data plane | Linux host with the WireGuard kernel module (`wg`), `nft`, `ip_forward` enabled by you, and return route/SNAT. The `bastiod` container does **not** have this capability by default. |
| Network | TCP to `bastiod` (443 via proxy), UDP to the WireGuard endpoint (default `51820`) of the embedded gateway/gateways. |
| Secrets | A strong, dedicated `BASTIO_ADMIN_JWT_SECRET` shared by all replicas; DB/Redis credentials (a random DB password: well-known ones fail production validation). |

## 3. Quick dev setup (not production)

```bash
make dev-up                            # postgres + redis (the mock IdP stays off: add --profile trial)
cp config.example.yaml config.yaml     # optional
make check                             # validate config, no DB needed
make migrate                           # apply migrations (idempotent)
make build                             # bin/bastiod, bin/bastio, bin/bastiogw
BASTIO_DEV_MODE=1 make run                # dev: fake WireGuard + noop firewall
```

Use a mock IdP for dev/test (no Google credentials needed): it speaks the same
authorization-code + PKCE flow and signs real RS256 ID tokens.

```bash
make build-idp
./bin/fakeidp                          # :8089, localhost only, default user alice
BASTIO_DEV_MODE=1 BASTIO_OIDC_ISSUER=http://localhost:8089 \
  BASTIO_OIDC_CLIENT_ID=bastio BASTIO_OIDC_CLIENT_SECRET=fake-client-secret \
  BASTIO_ADMIN_EMAILS=alice@example.com \
  BASTIO_SERVER_PUBLIC_URL=http://localhost:18080 \
  BASTIO_SERVER_ADDR=:18080 ./bin/bastiod
# then: ./bin/bastio login --code "$(e2e_login_code ...)" or open the printed URL
# ?user=bob selects a regular user (not in BASTIO_ADMIN_EMAILS) to try the 403
```

`fakeidp` is for dev/E2E **only** (random one-time codes, client id/secret, redirect
URI and PKCE are verified; a code can be exchanged once). When
`BASTIO_FAKEIDP_PUBLIC_URL` is a public host, it **refuses to start** without
`BASTIO_FAKEIDP_APPROVE_SECRET`, `/authorize` requires that secret (basic-auth
password or the `X-Approve-Secret` header) and the default user is
`bob` (not admin); see §4.6. In dev mode, `bastiod` uses a fixed admin JWT
secret (`config.DevAdminJWTSecret`) so replicas can verify each other's tokens;
this secret is rejected whenever `BASTIO_DEV_MODE` is not `1`.

## 4. Installing with pipe-to-shell

The `scripts/install.sh` installer runs from a URL, asks interactively for the
install-time parameters, and deploys full Docker by default:

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh
```

Because stdin is already taken by `curl`, questions are read from `/dev/tty`, not stdin. Every
value can be preset via `BASTIO_*` variables (use `sudo -E` to preserve them). Without
a TTY, the installer uses safe defaults for values that have one and **requires**
values that have none (public URL, Google client id/secret, admin emails, gateway
name, and so on);
set `BASTIO_INSTALL_NO_TTY=1` to force non-interactive mode.

### 4.1 Artifacts

`.github/workflows/release.yml` publishes, on pushing a `v*` tag, a GitHub Release and two container images:

```
bastio-<os>-<arch>.tar.gz          # bin/{bastiod,bastio,bastiogw} + install.sh (+ .sha256), 5 targets
bastio-source.tar.gz               # the repository snapshot (+ .sha256)
install.sh                         # the server/gateway installer (+ .sha256)
install-client.sh                  # the system-wide CLI installer (+ .sha256)
ghcr.io/pvk689/bastiod:<version>   # control plane image, linux/amd64 + linux/arm64, also :latest
ghcr.io/pvk689/bastiogw:<version>  # gateway agent image, linux/amd64 + linux/arm64, also :latest
```

The installer downloads from `https://github.com/pvk689/bastio/releases/latest/download/<artifact>` (or
`.../releases/download/<tag>/<artifact>` when a version is pinned) together with the `.sha256` file,
**refuses to install if the hash does not match**, and rejects absolute paths/`..` and any
symlink/hardlink entry in the archive before extracting; `curl` runs with `--proto '=https'
--proto-redir '=https'`. The `--mode=`/`--layout=` flags are validated after parsing.

`BASTIO_VERSION` (or `--version=<tag>`) pins a release; the default is `latest`. The Docker layout does
not build anything: it pulls the matching `bastiod`/`bastiogw` images, and the generated compose file keeps
the pin overridable through `BASTIO_VERSION`. `BASTIO_INSTALL_BASE_URL` points the binary downloads at a
mirror laid out as `<base>/<version>/<file>`, `BASTIO_INSTALL_IMAGE_PREFIX` at another registry, and
`BASTIO_INSTALL_BIN_DIR` skips the download for offline installs.

### 4.2 Server: full Docker stack (default)

The installer asks for: public URL, TLS mode (`proxy` or `self`), HTTP port, database
(`embedded`/`external`), Redis (`embedded`/`external`), the **Google OAuth client id
and client secret** (from a "Web application" client), the **admin email allowlist**,
admin JWT secret, gateway bootstrap token, WireGuard endpoint and subnet, and the
number of replicas (1 or 2). Secrets typed in are hidden on the tty; leave the
generated ones empty to auto-generate. There is no issuer/device-endpoint/admin-group
prompt: the issuer is `https://accounts.google.com` and admin rights are the email list.

The result is in `/opt/bastio-server/`:

- `docker-compose.yml`: postgres + redis + 1 or 2 `bastiod` + nginx (passive health check, no sticky sessions);
- `.env` (0600) holding every `BASTIO_*` for `bastiod`, `nginx.conf`, and
  `gateway-bootstrap.token` (0600) to copy to the gateways;
- if you choose `self`: the cert/key are copied into `certs/` (0600) and nginx listens on `443 ssl`;
  if you choose `proxy`: nginx listens on the HTTP port (default `8080`), TLS is terminated by the LB,
  and `bastiod` runs with `BASTIO_TLS_UPSTREAM=1`.

The migration runs one-shot before the stack starts, after which the installer polls `/healthz`.
Re-run to upgrade: **existing secrets and config are preserved**, only the pulled images change (the
installer runs `docker compose pull`). Unattended example:

```bash
export BASTIO_SERVER_PUBLIC_URL=https://bastio.example.com BASTIO_INSTALL_TLS_MODE=proxy
export BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com
export BASTIO_OIDC_CLIENT_SECRET=...                  # from the Google client
export BASTIO_ADMIN_EMAILS=admin@example.com,ops@example.com
export BASTIO_ADMIN_JWT_SECRET="$(openssl rand -hex 32)"
export BASTIO_GATEWAY_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh
```

The installer prints the redirect URI to register in the Google client
(`{BASTIO_SERVER_PUBLIC_URL}/auth/google/callback`) and the admin addresses it
wrote. Re-running keeps the client id/secret and the allowlist from the existing
`.env` unless new values are supplied.

Embedded database/Redis generate their own passwords (only `[A-Za-z0-9._~-]`); re-running
the installer **preserves** `POSTGRES_PASSWORD`/DSN (the `pgdata` volume keeps the first
password), the admin JWT secret, bootstrap token, OIDC client secret and Redis password from the
existing `.env` (the OIDC secret/Redis password only change when you pass new values via `BASTIO_*`; to
rotate an auto-generated secret, edit `.env`). To use an existing DB/Redis, choose `external` and
provide the DSN/address.

Fail-closed like `bastiod`: production requires HTTPS + TLS + IdP + strong secrets (the installer
rejects short or well-known secrets, including `config.DevAdminJWTSecret`). **The Docker install
runs `bastiod` in control-plane mode** (`BASTIO_EMBEDDED_DATAPLANE=0`): the container
has no `NET_ADMIN`, so it sets up no WireGuard/nftables, and every tunnel lives on a gateway
(`--mode=gateway`, §4.3); a session needing a destination that no gateway declares returns `503 no_gateway`
instead of a fake profile. This mode does **not** disable production checks (unlike `BASTIO_DEV_MODE`).
Dev mode is only enabled deliberately with `--dev`/`BASTIO_INSTALL_DEV_MODE=1` plus a confirmation by typing `dev`
on the TTY (without a TTY you also need `BASTIO_INSTALL_ALLOW_DEV=1`); an inherited `BASTIO_DEV_MODE` via
`sudo -E` is ignored. The `./state:/data` mount keeps the server key across container recreation.
`proxy` mode publishes nginx's HTTP port on `127.0.0.1` (bastiod trusts `BASTIO_TLS_UPSTREAM=1`,
so the plaintext port must not be exposed externally); set `BASTIO_INSTALL_BIND=0.0.0.0` when the TLS proxy is on a
different host/network. nginx proxies `/readyz` to bastiod (reflecting real Postgres/Redis state).

### 4.3 Gateway joining an existing cluster

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh -s -- --mode=gateway
```

The installer asks for the control plane URL (HTTPS), gateway name, region, endpoint, lease
subnet, destination CIDRs, interface and bootstrap/identity token. It creates
`/opt/bastio-gateway/` with a `bastiogw` service using `network_mode: host`,
`NET_ADMIN`/`NET_RAW`, a state mount holding the token/key (0600), running the
`ghcr.io/pvk689/bastiogw` release image (which has `nft`, `ip`, `wg`; its source is `deploy/Dockerfile.bastiogw`). The compose file does **not** contain bastiod/
postgres/redis, because the gateway only joins an existing cluster. The host still needs
`ip_forward` enabled and a return route/SNAT to the lease subnet (see §8).

### 4.4 Client and binary layout

```bash
# client: system-wide CLI (root, no Docker; recommended for `sudo bastio connect`)
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
# client: per-user CLI in ~/.local/bin (no root; root must find it in PATH to connect)
curl -fsSL .../latest/install.sh | sh -s -- --mode=client
# keep the old install method: binary + systemd instead of Docker
curl -fsSL .../latest/install.sh | sudo -E sh -s -- --layout=binary
```

`install-client.sh` requires root, verifies the release tarball's SHA-256 and installs
`/usr/local/bin/bastio` (0755 root:root); it writes no config, state or tokens. Users then
run `BASTIO_KEYCHAIN=file bastio login` as themselves and `sudo bastio connect` (see §9); the
file choice is remembered so root can read the 0600 token. The per-user client
install still installs `bastio` into `$HOME/.local/bin` and writes
`~/.config/bastio/config.yaml`; sudo usually does not search that directory, so the
system-wide install is the supported path for `sudo bastio connect`.
The binary layout still asks interactively, installs binaries into `/usr/local/bin`, writes
`/etc/bastio/{config.yaml,bastiod.env}` (0600), runs `bastiod -migrate` **with the service's exact env**
(reading `.env` line by line, not `source`), enables the `bastio.service` unit and then polls `/healthz`. This
layout runs on the host, so it **requires external PostgreSQL/Redis** (the compose hostnames `postgres`/`redis`
do not exist); the embedded data plane stays enabled (set `BASTIO_EMBEDDED_DATAPLANE=0`
at install time if you want a pure control plane).

Values written to the env file must be a single line, with no spaces or the characters
`$`, single/double quotes, backtick, `;`, `[`, `]`; URLs of the form
`postgres://...?sslmode=disable` are valid.

### 4.5 Security notes

Pipe-to-shell means running code from that URL as root: only use a URL you
control, read the script before running it if unsure, and let the installer verify
the SHA-256 itself rather than extracting unknown artifacts by hand. Generated secrets are not printed to stdout.
If the health check fails, the script exits non-zero (see `docker compose -f ... logs`
or `journalctl -u bastio`). The installer tests run in a sandbox, never touching the real
`/etc`/`/opt`, and include the prompt path via a pseudo-terminal:

```bash
make test-install         # 117 assertions: server/gateway installer (binary, Docker, gateway join, trial IdP, checksum, prompt, fail-closed, self-TLS, re-run keeps secrets, dev opt-in, symlink)
make test-install-client  # 34 assertions: system-wide CLI installer (root check, latest/pinned URL, SHA-256, symlink/hardlink/traversal, sandbox prefix, release assets)
```

### 4.6 PoC/trial with the mock IdP

> **Warning:** `fakeidp` signs in whoever reaches `/authorize`. If it is public
> without a secret, a stranger gets a tunnel, so `fakeidp` **refuses to start**
> when `BASTIO_FAKEIDP_PUBLIC_URL` is a public host and
> `BASTIO_FAKEIDP_APPROVE_SECRET` is missing. It is a mock IdP; never use it for
> real data.

`fakeidp` implements the same authorization-code + PKCE flow as Google:
discovery, `/authorize`, `/token`, `/jwks` and `/userinfo`, with real RS256 ID
tokens. `?user=alice|bob` selects the identity (`alice@example.com` is the admin
in the trial stack, `bob@example.com` is a regular user). There are three ways to
use it, and none of them is part of a normal install:

1. **Local dev compose profile** (repo checkout, no Google client needed):

   ```bash
   docker compose -f deploy/docker-compose.yml --profile trial up -d
   # fakeidp listens on 127.0.0.1:8089, issuer http://localhost:8089
   BASTIO_DEV_MODE=1 BASTIO_OIDC_ISSUER=http://localhost:8089 \
     BASTIO_OIDC_CLIENT_ID=bastio BASTIO_OIDC_CLIENT_SECRET=fake-client-secret \
     BASTIO_ADMIN_EMAILS=alice@example.com go run ./cmd/bastiod
   ```

   The service builds `deploy/Dockerfile.bastiod` locally; the image carries
   `/usr/local/bin/fakeidp` but the default entrypoint is still `bastiod`.

2. **Installer `--trial`** (Docker server layout only). The installer adds a
   `fakeidp` service to the generated stack, served by nginx at
   `{public_url}/fakeidp/`, so the issuer is the public HTTPS URL and the browser
   can complete the redirect. The approve secret is generated and written to
   `/opt/bastio-server/fakeidp-approve.token` (0600); sign in at the mock IdP with
   any username and that password. The installer logs a PoC warning.

3. **Manual public fake IdP** (existing cluster): run `fakeidp` somewhere the
   browser and `bastiod` can both reach, and set:

   ```
   BASTIO_OIDC_ISSUER=https://idp.example.com
   BASTIO_OIDC_CLIENT_ID=bastio
   BASTIO_OIDC_CLIENT_SECRET=fake-client-secret
   BASTIO_FAKEIDP_PUBLIC_URL=https://idp.example.com
   BASTIO_FAKEIDP_APPROVE_SECRET=<long random string>
   BASTIO_ADMIN_EMAILS=alice@example.com
   BASTIO_OIDC_ALLOW_INSECURE_ISSUER=1   # only when the issuer itself is http on a private host
   ```

`/authorize` requires the approve secret (basic-auth password or
`X-Approve-Secret`) whenever the fake IdP is public. The client id/secret defaults
are `bastio` / `fake-client-secret` (`BASTIO_FAKEIDP_CLIENT_ID`,
`BASTIO_FAKEIDP_CLIENT_SECRET`).

### 4.7 Internet through the VPN (full tunnel)

By default (split tunnel) only the CIDRs in rules go into WireGuard; the client's internet still goes
via the original default route. To send all traffic (including DNS) through the VPN, create a
**full tunnel** rule (`full_tunnel: true`, empty destinations, empty ports/protocols = allow
all ports, effect `allow`, appropriate subject). This rule **wins** over matching split-tunnel
rules: the single profile gets AllowedIPs `0.0.0.0/0, ::/0`, and the client replaces the default route
with `dev <wg-iface>` but keeps a `/32` host route to the endpoint so it does not lose the connection
to the control plane. A full tunnel rule with empty ports makes the firewall allow-all, so do not
use it together with the "443 only" demo model if you need to enforce ports.

On the gateway side, WireGuard + policy are not enough: the host must forward and NAT the peer subnet to the
internet. Example rules below live in `/opt/bastio-gateway/start.sh` (re-run when
`bastio-gateway.service` restarts), deterministic/idempotent:

```bash
EXT_IF=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
# Docker sets FORWARD policy=drop; DOCKER-USER is the chain built for user rules.
iptables -C DOCKER-USER -i wgbastio0 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i wgbastio0 -j ACCEPT
iptables -C DOCKER-USER -o wgbastio0 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -o wgbastio0 -j ACCEPT
# Cloud NAT turns the internal IP (the gateway's internal IP) into the public IP; peers need to masquerade out the same iface.
iptables -t nat -C POSTROUTING -s 198.51.100.0/24 -o "$EXT_IF" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 198.51.100.0/24 -o "$EXT_IF" -j MASQUERADE
sysctl -w net.ipv4.ip_forward=1
```

Without `-o wgbastio0`, packets go out (the NAT counter increases) but return packets are dropped by
`table ip filter` FORWARD `policy drop`; without MASQUERADE, internet destinations do not know the
way back to the subnet `198.51.100.0/24`. Verify from the client: `curl https://example.com` returns 200,
on the gateway the `nft -a list chain ip nat POSTROUTING | grep 198.51.100` counter increases and
`wg show wgbastio0` shows a handshake/transfer.

On `disconnect`/`logout`, the Linux client must restore the original default route **before**
removing the interface (`internal/tunnel.DownWithEndpoint`): if the interface is removed first, there is no route
left to the control plane, so the revoke call fails and the peer/IP lease leaks.

## 5. IdP configuration (Google)

Google is the only IdP; the control plane is a confidential OIDC web client. The
same client serves the CLI and the admin UI (the redirect URI is shared), so one
client per Bastio deployment is enough.

1. In the Google Cloud Console create (or reuse) a project and configure the
   **OAuth consent screen**:
   - User type **External** (personal Gmail is allowed; "Internal" is not
     required and Bastio sends no `hd` restriction).
   - Scopes: `openid`, `email`, `profile` only. They are non-sensitive, so no
     Google verification review is needed.
   - While the app is in **Testing**, add every operator address as a **test
     user**; otherwise Google refuses the sign-in. Publish the app when the
     operator list is stable.
2. Create **Credentials → OAuth client ID → Web application**.
3. Authorized redirect URI: `https://<server.public_url>/auth/google/callback`
   (dev: `http://localhost:8080/auth/google/callback`). It must match
   `BASTIO_SERVER_PUBLIC_URL` exactly; a mismatch is answered by Google with
   `redirect_uri_mismatch` before Bastio is reached.
4. Put the client id/secret in `oidc.client_id`/`oidc.client_secret`
   (`BASTIO_OIDC_CLIENT_ID`, `BASTIO_OIDC_CLIENT_SECRET`). The issuer defaults to
   `https://accounts.google.com`; `oidc.scopes` defaults to `openid email
   profile` and `openid` is mandatory (the ID token is the identity).
5. Set `admin.emails` / `BASTIO_ADMIN_EMAILS` to the Google addresses of the
   operators allowed into `/ui/` and the admin API (comma-separated,
   case-insensitive). Admin rights are only this allowlist: there is no IdP
   group, no shared token and no admin CLI. Every `/admin/*` request re-checks the
   current email, so removing an address cuts access immediately.
6. No IdP groups or posture claims exist. Users are created on first login with no
   groups; assign local groups in the admin UI and reference them by name in rules.
   Rules with a `device_posture` block are rejected (`400 invalid_rule`).

Production validation fails closed if the issuer is not https, the client id/secret
is empty, or the admin allowlist is empty. `deploy/docker-compose.ha.yml` refuses
to start until `BASTIO_OIDC_CLIENT_ID`, `BASTIO_OIDC_CLIENT_SECRET` and
`BASTIO_ADMIN_EMAILS` are set; no IdP container runs in that stack.

## 6. `bastiod` configuration

`bastiod` reads an optional YAML (`-config /path/config.yaml`) and then applies `BASTIO_*` variables,
so **env wins over YAML**. Full sample: [`config.example.yaml`](../config.example.yaml).

| Group | Variable (env) | Default / notes |
| --- | --- | --- |
| Server | `BASTIO_SERVER_ADDR` | `:8080` |
| | `BASTIO_SERVER_PUBLIC_URL` | `https://bastio.example.com`: HTTPS required in production |
| | `BASTIO_TLS_CERT`, `BASTIO_TLS_KEY` | cert/key if `bastiod` terminates TLS |
| | `BASTIO_TLS_UPSTREAM=1` | use when a proxy terminates TLS instead of a cert/key |
| | `BASTIO_DEV_MODE=1` | **dev/E2E only**; fake data plane + skips all production checks |
| | `BASTIO_EMBEDDED_DATAPLANE=0` | pure control plane (no WireGuard/nftables in bastiod); **still validates production**; a destination no gateway covers → `503 no_gateway` |
| DB | `BASTIO_DATABASE_URL` | `postgres://bastio:<random password>@localhost:5432/bastio?sslmode=disable`; a strong password is required when not dev: an empty or well-known one (`bastio`, `postgres`, ...) is rejected |
| | `BASTIO_ALLOW_WEAK_DB_PASSWORD` | empty. `=1` waives the weak-password check for a throwaway database on a private network (the data-plane E2E uses it); never for a real deployment |
| | `BASTIO_DB_MAX_CONNS` | `10` |
| Redis | `BASTIO_REDIS_ADDR`, `BASTIO_REDIS_PASSWORD`, `BASTIO_REDIS_DB` | `localhost:6379`, index `0` (separate environments by using separate indexes) |
| OIDC | `BASTIO_OIDC_ISSUER`, `BASTIO_OIDC_CLIENT_ID`, `BASTIO_OIDC_CLIENT_SECRET` | `https://accounts.google.com`; client id/secret required in production |
| | `BASTIO_OIDC_SCOPES` | `openid email profile` (space or comma separated; `openid` is mandatory) |
| WireGuard | `BASTIO_WG_INTERFACE`, `BASTIO_WG_ENDPOINT`, `BASTIO_WG_SUBNET`, `BASTIO_WG_MTU`, `BASTIO_WG_KEY_FILE` | `wg0`, `bastio.example.com:51820`, `10.42.0.0/24`, `1420`, `wg0.key`. `dns` can only be set in YAML. |
| Policy | `BASTIO_SESSION_TTL`, `BASTIO_REFRESH_TTL` | `8h`, `720h` (30 days; rotating refresh + reuse detection) |
| Admin | `BASTIO_ADMIN_JWT_SECRET` | **required, strong** when not dev; ≥16 characters, not a sample value; same value on every replica |
| | `BASTIO_ADMIN_EMAILS`, `BASTIO_ADMIN_TTL` | comma-separated, case-insensitive Google email allowlist (required in production), `1h` (max `12h`; the admin JWT is also checked against the user's current email on every request, so removing an address revokes access immediately) |
| Gateway | `BASTIO_GATEWAY_BOOTSTRAP_TOKEN`, `BASTIO_GATEWAY_REGION`, `BASTIO_GATEWAY_STALE_AFTER` | the bootstrap token is only used for the first registration (≥32 characters, not a sample value: production rejects weak tokens; `openssl rand -hex 32`); an online gateway cannot be rebound unless an admin arms it (`POST /admin/gateways/{id}/rebind`) or the gateway is stale (`2m`) and the public key matches |
| Rate limit | `BASTIO_TRUSTED_PROXIES` | empty. Set the CIDR/IP of the reverse proxy (nginx/Caddy/LB) in front of bastiod, for example `172.16.0.0/12`: `X-Forwarded-For` is only trusted when the TCP peer is in this list, otherwise **all clients share one bucket** of the proxy and a single host can lock the whole organization out of login. The installer/HA compose already set the docker network value and nginx overwrites `X-Forwarded-For $remote_addr`; behind Caddy/another LB you must enable `real_ip` in nginx (`set_real_ip_from`, `real_ip_header X-Forwarded-For`, `real_ip_recursive on`). |
| OIDC (https) | `BASTIO_OIDC_ALLOW_INSECURE_ISSUER` | empty. Production requires the OIDC issuer to be `https` (the ID token decides the identity). `=1` allows `http://` **only** for non-public hosts (loopback, private IP, a single-label name like `http://fakeidp:8089`, `.internal`/`.local`): for internal fakeidp PoCs without enabling dev mode; a public issuer over http is still rejected. |
| Maintenance | `BASTIO_REAPER_INTERVAL` | `1m` (use `1s` when testing) |

Pre-run check (fail-closed, no DB needed):

```bash
make check                 # = go run ./cmd/bastiod -check
bastiod -migrate              # apply migrations once, only then do a rolling upgrade
```

When not in dev mode, `bastiod` refuses to start if `public_url` is not HTTPS, if the
TLS cert/key is missing without `BASTIO_TLS_UPSTREAM=1`, if `BASTIO_ADMIN_JWT_SECRET` is empty/
weak, or if the database DSN carries an empty or well-known password (`BASTIO_ALLOW_WEAK_DB_PASSWORD=1`
waives only the last check). There is no shared admin token to fall back on (`X-Admin-Token` /
`BASTIO_ADMIN_TOKEN` do not exist).

## 7. Deploying the control plane

### 6.1 Single instance (directly on a host)

```bash
install -d -m 0700 /etc/bastio
# /etc/bastio/bastiod.env holds the BASTIO_* from section 5 (chmod 0600); do not commit secrets
go build -o /usr/local/bin/bastiod ./cmd/bastiod
/usr/local/bin/bastiod -migrate          # once
/usr/local/bin/bastiod -config /etc/bastio/config.yaml
```

systemd example (adjust the user/paths as appropriate):

```ini
[Unit]
Description=Bastio control plane
After=network-online.target postgresql.service redis.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/bastio/bastiod.env
ExecStart=/usr/local/bin/bastiod -config /etc/bastio/config.yaml
Restart=on-failure
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
```

`bastiod` handles `SIGTERM` with a bounded graceful shutdown (~10s) so that `/policy/stream`
long-polls can exit in time. If you use the embedded gateway, the service user needs the
`CAP_NET_ADMIN` capability and the host must have the `wireguard` module; otherwise, register
remote gateways covering **every** destination CIDR so no traffic falls back to the embedded one.

### 6.2 HA (two replicas + nginx)

```bash
export BASTIO_ADMIN_JWT_SECRET="$(openssl rand -hex 32)"
export BASTIO_POSTGRES_PASSWORD="$(openssl rand -hex 24)"   # used by the bundled postgres and the default DSN
export BASTIO_REDIS_ADDR='redis:6379'
docker compose -f deploy/docker-compose.ha.yml up -d
curl -fsS http://localhost:8080/healthz
curl -fsS http://localhost:8080/readyz
```

- Both replicas run migrations themselves (idempotent, advisory-lock); safe when
  started simultaneously; to be stricter, run a one-shot `bastiod -migrate` first.
- `/healthz` is process liveness; `/readyz` is returned by nginx for the LB. No
  sticky sessions are needed: tokens are re-validated against PG/Redis on every request.
- HA compose defaults to `BASTIO_DEV_MODE=0` + `BASTIO_EMBEDDED_DATAPLANE=0` (control plane,
  validating production; needs a strong `BASTIO_ADMIN_JWT_SECRET` and an HTTPS public URL) and publishes nginx
  on `127.0.0.1`. You need TLS in front and a real gateway fleet. See `docs/ha.md`
  for the rest of what must be done outside compose (secrets, IdP, managed PG/Redis,
  observability).
- Rolling upgrade: build the image once, recreate each replica in turn, wait for `/healthz`
  before doing the other replica. Do not stop the last replica before its replacement is up.

## 8. Deploying remote gateways

On the control plane (only needed for registration/bootstrap):

```bash
export BASTIO_GATEWAY_BOOTSTRAP_TOKEN='<secret>'
```

On **each** gateway host (Linux, with `wg`, `nft`, `CAP_NET_ADMIN`):

```bash
export BASTIO_GW_CONTROL_URL='https://bastio.example.com'
export BASTIO_GW_TOKEN='<bootstrap token>'          # first time; becomes the identity token afterwards
export BASTIO_GW_NAME='sg-1'
export BASTIO_GW_REGION='ap'
export BASTIO_GW_ENDPOINT='sg1.example.com:51820'
export BASTIO_GW_SUBNET='198.51.100.0/24'              # lease pool, NOT a destination
export BASTIO_GW_INTERFACE='wg0'
export BASTIO_GW_DESTINATIONS='10.29.0.0/16,10.57.0.0/16'  # destination CIDRs the gateway serves
export BASTIO_GW_KEY_FILE='gateway.key'                    # private key, 0600 (default)
go build -o /usr/local/bin/bastiogw ./cmd/bastiogw
/usr/local/bin/bastiogw
```

Important deployment rules:

- `BASTIO_GW_DESTINATIONS` is the **rule destination**; `BASTIO_GW_SUBNET` is the IP pool. The subnet
  must be a valid CIDR and must not overlap the server subnet (`10.42.0.0/24`) or another
  gateway's subnet; a wrong one gets `400 invalid_request` / `409 subnet_overlap`.
- The bootstrap token is only used the first time; `bastiod` then issues a dedicated identity token, which the agent stores
  in `gateway.token` (0600, or `BASTIO_GW_TOKEN_FILE`). Multiple gateways can share the
  bootstrap token without overwriting each other.
- Re-registering with an identity token does **not** change `name/region/endpoint/subnet/
  public_key/destinations`. To change them, delete the gateway (after revoking all peers,
  otherwise it returns `409 gateway_has_peers`) and then register again with the bootstrap token.
- The gateway host enables `net.ipv4.ip_forward` itself (and IPv6 if used), has a route to
  the destinations and a return route/SNAT to `BASTIO_GW_SUBNET`. The agent only renders nftables.
- Upgrade **all** agents to the new version before enabling full tunnel rules or IPv6 destinations
  on remote gateways: an old agent renders without `table ip6 bastio` and fails `nft -f -`
  with `::/0`.
- `BASTIO_GW_DRY_RUN=1` still registers and receives real commands but does not change the data plane.
  Use it to test control plane connectivity; it says nothing about traffic.

Admin UI → Gateways shows the declared CIDRs; here you can only view or delete gateways; they
register themselves, so there is no Add button.

## 9. Deploying clients

Install the CLI system-wide on each client machine (one time; root needed for the
WireGuard device):

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
# pin a release: ... | sudo BASTIO_VERSION=v0.2.1 sh
```

Then, as the user:

```bash
BASTIO_KEYCHAIN=file bastio login  # remembered for the root connect
sudo bastio connect                # creates wg0 + routes per policy
bastio status
bastio status --json               # stdout is JSON only, progress goes to stderr
sudo bastio disconnect             # removing the interface needs root
sudo bastio logout                 # or logout after disconnecting
sudo bastio update                 # replace /usr/local/bin/bastio (root:root 0755)
bastio update --check              # read-only, works as the user
```

`sudo bastio connect` uses the invoking user's home/config directory, not root's:
it resolves `SUDO_USER` (and checks `SUDO_UID`/`SUDO_GID`), then writes
`state.json`, `wg.key`, `wg.conf` and the 0600 file-fallback refresh token there
and chowns them to that user. `XDG_CONFIG_HOME` is ignored under sudo (it comes
from the caller's environment and could point at `/etc` or another user's home).
No `--preserve-env=HOME` is needed.
A root shell started with `sudo -i` still exports `SUDO_USER`; bastio then uses the
invoking user's config. Use `env -u SUDO_USER bastio ...` for root's own config.
 The user can therefore run `bastio status`,
`bastio whoami` and `bastio update --check` without sudo afterwards. If the
invoking user cannot be resolved, the command fails clearly rather than writing
into root's config. `bastio login` is refused under sudo (the browser/token
belongs to the user); sign in as yourself, then connect with sudo. A non-root
`disconnect`/`logout` while the tunnel is up fails with
`sudo bastio disconnect`/`sudo bastio logout` and keeps the state; root deletes
the device only after verifying it is a WireGuard link with the session key and
using the root-owned teardown record (`/run/bastio/<uid>/session.json`, Linux), never
routing data from user-writable state. A session from an older client has no
record: remove it once with `sudo ip link del <iface>`. The record and the
sudo-to-root boundary are Linux-only; the experimental macOS/Windows clients run
per-user and keep the previous teardown path.

Desktop-keyring limitation: root cannot open the user's session keyring, so a
system install uses the 0600 file backend. `BASTIO_KEYCHAIN=file bastio login`
records that choice (`keychain-backend` marker) so every later process, including
sudo, uses the same file; without the marker root reports the keyring as
unavailable and prints the exact login command. A headless login without a usable
keyring falls back to the file and records it automatically. Never run the login
under sudo.

- `XDG_CONFIG_HOME` must be absolute for non-sudo use; under sudo the config
  directory is always the invoking user's platform default. The refresh token
  lives in the OS keychain (`secret-tool`/a 0600 file on Linux, Keychain on
  macOS); `state.json`, `wg.key`, `wg.conf` live in the config dir with 0600
  permissions. Under sudo the keychain file backend is used and every written
  file is owned by `SUDO_UID:SUDO_GID`.
- Split tunnel by default. A `full_tunnel: true` rule replaces the default route and keeps the host
  route to the endpoint. The client gets one profile/interface (`wg0`, `wg1`, …) for
  each gateway serving the destination; the CLI prints the result of profile 0, and scripts that need all
  profiles should use the `POST /sessions` API or `bastio ... --json`.
- Cross-compile: `GOOS=windows GOARCH=amd64 go build ./...` and
  `GOOS=darwin GOARCH=arm64 go build ./...`. The Windows/macOS runtime is only
  verified via unit tests/cross-compile on Linux; the real data plane is E2E-tested
  on Linux/KVM.

## 10. Admin onboarding and the first rule

1. Open `https://bastio.example.com/ui/` and press **Sign in with Google** using an
   address in `BASTIO_ADMIN_EMAILS`. The callback returns to
   `/ui/?login_code=…`; the UI exchanges the code for an admin JWT (TTL `1h`),
   stores it in `sessionStorage` and removes the code from the address bar. Sign
   in again when it expires.
2. Go to **Groups**: Google logins create users with no groups, so create a local group (for example
   `engineering`) and assign members via `PUT /admin/groups/{id}/members`. Every group is local
   (`source=local`); there are no IdP groups or posture claims any more.
3. Go to **Policy rules** and create a rule. The subject group uses the group **name**, not the
   UUID. Example:

```json
{
  "name": "engineering-web",
  "priority": 10,
  "effect": "allow",
  "subjects": {"groups": ["engineering"]},
  "destinations": ["10.29.0.0/16"],
  "ports": [443],
  "protocols": ["tcp"],
  "dns": "10.42.0.1",
  "full_tunnel": false
}
```

4. Use **Test policy** to check the decision before applying. `enabled` is stored
   exactly as sent; changing a rule re-applies the firewall immediately for every active peer,
   with no client reconnect needed. No matching rule → **default deny**.
5. The remaining screens: Users (disable/enable → revoke sessions + clean up peers),
   Sessions (revoke), Gateways (view/delete), Audit log (every mutation has a real
   `actor_id` and `via=admin_jwt`).

Calling the API directly (scripts/CI) is still possible: `context=ui` Google login code →
`POST /admin/login {"login_code": ...}` → Bearer
admin JWT for every `/admin/*`. See the curl examples in `docs/operations.md` §4.

## 11. Verification before going live

```bash
make all                     # gofmt + go vet + go test -race + build
make build-ui                # only when editing the UI; also rebuilds internal/api/adminui/dist
bash -n e2e/*.sh e2e/vm/*.sh
docker compose -f deploy/docker-compose.yml config
BASTIO_ADMIN_JWT_SECRET=... BASTIO_POSTGRES_PASSWORD=... docker compose -f deploy/docker-compose.ha.yml config
GOOS=windows GOARCH=amd64 go build ./...
GOOS=darwin  GOARCH=arm64  go build ./...
```

Smoke flow on the freshly deployed system:

1. `curl -fsS https://bastio.example.com/healthz` and `/readyz` (if using nginx).
2. Open `/ui/` and sign in via SSO as an admin user; try a regular user → `403`.
3. Create a rule for a CIDR and click Test policy; run `bastio login` + `bastio connect` from a
   real client; check that the interface/endpoint/AllowedIPs match the target gateway.
4. Access a resource in the allowed CIDR (correct port/protocol) → reachable; wrong port or a
   CIDR outside the rule → blocked. Change/delete the rule → access is lost without reconnecting.
5. Revoke a session in the UI → the peer/lease disappears on **every** gateway holding a peer;
   disable a user → all sessions are revoked and the next `POST /sessions` returns
   `403 user_disabled`.
6. Full E2E (uses a dedicated DB/Redis, does not touch the running environment):

```bash
bash e2e/main.sh && bash e2e/gateway.sh && bash e2e/ha.sh
sudo bash e2e/dataplane.sh          # real wg + nftables in a netns, needs CAP_NET_ADMIN
bash e2e/vm/dataplane-vm.sh         # real wg + nftables in a KVM guest kernel
```

See `e2e/README.md` for what each script does and does not cover. `BASTIO_E2E_EXTERNAL=1`
is for when services already exist; always point E2E at a dedicated DB/Redis.

## 12. Operations & common incidents

| Symptom | Cause / fix |
| --- | --- |
| `bastiod` exits: `insecure production config` | Missing HTTPS `public_url`, missing TLS cert/key without `BASTIO_TLS_UPSTREAM=1`, a weak admin JWT secret, or a database DSN whose password is empty/well-known (`bastio`, `postgres`, ...). This fail-closed behavior is deliberate. |
| `/admin/*` returns `401` | Missing/wrong admin JWT. The JWT has no refresh: redo the Google login and then `POST /admin/login`. |
| `/admin/login` returns `403` | The email is not in `BASTIO_ADMIN_EMAILS`, the login code was minted for `context=cli` (start from `/auth/google/start?context=ui`), or the user is disabled (which also blocks old JWTs). |
| `429` with `Retry-After` | Per-IP rate limit via Redis Lua; reduce polling frequency/wait. If Redis fails it fails open. |
| Rule changed but old traffic still flows | A remote gateway has not received `firewall_apply`: check that the agent is online/acking and the failed-command log; a changed rule has already been re-applied to embedded peers. |
| Gateway `offline` does not come back on its own | An admin-set offline is sticky; heartbeat does not turn it back on. Delete/re-register or set it again via the API/the DB owner. |
| `409 gateway_has_peers` | Revoke/disconnect every session using the gateway before deleting it. |
| Gateway registration `409 subnet_overlap` / `400 invalid_request` | The lease pool subnet overlaps or is an invalid CIDR. Do not confuse `BASTIO_GW_SUBNET` (pool) with `BASTIO_GW_DESTINATIONS` (destinations). |
| Peer connects but traffic does not reach the destination | The gateway host lacks `ip_forward`, a route to the destination, or a return route/SNAT; check nftables `table ip bastio`/`table ip6 bastio`. |
| `nft -f -` fails with `::/0` | An old agent has not rendered `table ip6 bastio`; upgrade the agent before using full tunnel/IPv6. |
| IP lease not returned | Check that every cleanup path goes through `peerIPText`/`parsePeerIP` (`peers.assigned_ip` has the `/32` form) and enqueues commands to every gateway: see `AGENTS.md §3` invariant 4. |
| Expired session leaves a leftover peer | The reaper runs every `BASTIO_REAPER_INTERVAL`; the advisory lock `BSTREAP1` lets it run on any replica. The log only contains counts. |

After deployment, maintain: Postgres backups, Redis persistence, rotation of
`BASTIO_ADMIN_JWT_SECRET` (synchronized across all replicas), alerts on reaper/rate-limit/DB/Redis,
and a check of the `bastiogw` version before each rollout of IPv6/full tunnel rules. The safety
decisions and gotchas are in [`AGENTS.md`](../AGENTS.md); read it before modifying
code or production configuration.
