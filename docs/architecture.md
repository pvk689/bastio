# Bastio architecture (a WireGuard-based VPN)

This document describes the architecture, the data model and the design decisions. Deployment/operations guides are in the other documents under `docs/`.

## 1. Goals & scope

Build the Bastio system (a self-hosted VPN) with:

- Data plane: WireGuard (kernel module) as the encryption/forwarding layer.
- Client: a CLI running on Linux/macOS/Windows, with no need to hand-write `.conf` files.
- Authentication: SSO via OIDC/SAML (Google, Azure AD, Okta, Keycloak, GitHub...). The CLI uses the OAuth 2.0 Device Authorization Grant (RFC 8628) so users can log in without opening a browser on the same machine.
- Authorization: policies (rules) by **user** and **group**: allow/deny by destination (CIDR), port/protocol, time window, and device state. Default deny.

Core principle: WireGuard only identifies peers by key and has no concept of a user. A control plane is therefore needed between SSO and WireGuard: authenticate the user → issue a temporary key + IP → configure the peer → apply policy. The client only holds the private key it generated itself; the server never sees the private key.

### Design assumptions
- Self-hosted deployment; supports one or several gateways (see `gateways.md`).
- Decided: IdP = self-hosted Keycloak (realm `bastio`, client `bastio-cli`, Device authorization grant enabled). OIDC/OAuth 2.0; Device Flow (RFC 8628) preferred, with Authorization Code + PKCE (localhost callback) as the fallback.
- Short sessions (8h), long refresh token (30 days, rotating), key rotated on every `connect`.
- Decided: split tunnel by default; full tunnel for groups with high security requirements.
- The Linux client is the verified path; macOS/Windows are experimental (see `windows.md`).

---

## 2. Overall architecture

```
                    ┌───────────────────────────────────────────┐
                    │              CONTROL PLANE                │
   ┌──────────┐     │  ┌─────────┐  ┌──────────┐  ┌──────────┐  │
   │  Client  │◄───►│  │  Auth   │  │  Policy  │  │  Peer/   │  │
   │   CLI    │ HTTPS  │  Service│  │  Engine  │  │  IPAM    │  │
   └────┬─────┘     │  └────┬────┘  └────┬─────┘  └────┬─────┘  │
        │           │       │            │            │        │
        │           │  ┌────▼────────────▼────────────▼────┐   │
        │           │  │  PostgreSQL  |  Redis (session,   │   │
        │           │  │  (Users/Groups/Rules/Audit)  codes │  │
        │           │  └───────────────────────────────────┘   │
        │           └──────────────────┬──────────────────────┘
        │                              │ gRPC/netlink
        ▼                              ▼
   ┌─────────┐   WireGuard    ┌──────────────────┐
   │ wg iface│◄══════════════►│  GATEWAY (kernel)│
   │ (local) │   encrypted    │  nftables enforcement
   └─────────┘                └──────────────────┘
```

Components:

| Component | Responsibility |
|---|---|
| **Auth Service** | OIDC client, Device Flow (device code + polling), validates ID/access tokens, maps `sub`/claims → user, issues internal access/refresh tokens, rotates refresh tokens. |
| **Policy Engine** | Manages users/groups/rules, collects groups from IdP claims + local groups, evaluates by priority, default deny, returns a "policy decision" (CIDR, ports, DNS, time window). |
| **Peer/IPAM Manager** | Allocates/releases /32 IPs from the pool, registers/removes peers on WireGuard (`wgctrl`), updates nftables sets, tracks expired sessions. |
| **API Gateway** | HTTPS/gRPC for clients, REST for admins. Rate limiting, TLS, auth middleware. |
| **Store** | PostgreSQL (durable data: users, groups, rules, peers, audit), Redis (device codes, sessions, IP leases, policy cache). |
| **Enforcer** | nftables/iptables on the gateway: blocks destinations outside policy, logs violations. Complements AllowedIPs (WireGuard AllowedIPs does not restrict the client's destinations; see §6). |
| **Client CLI** | SSO login, generates the keypair, requests the configuration, brings up the wg interface, shows status, disconnects, revokes. |

---

## 3. Login & connect flow

```
1. bastio login
   CLI ──► Auth Service: POST /device/code
   CLI opens the IdP page (verification_uri_complete, code pre-filled) in a browser;
   prints "Open https://idp/device and enter CODE-ABCD" to stderr as the fallback
   (--no-browser/BASTIO_NO_BROWSER=1 for headless use)
   CLI polls POST /token (every 5s) ──► waits for the user to approve in the browser
   IdP returns access+refresh token → Auth maps them to an internal session
   CLI stores the refresh token in the OS keychain (keyring/Keychain/DPAPI)

2. bastio connect
   CLI generates a new WG keypair (ephemeral, in-memory + temporary 0600 file)
   CLI ──► API: POST /sessions { pubkey, access_token }
       → validate token, resolve user+groups
       → Policy Engine.evaluate() → allowed CIDRs, ports, DNS
       → IPAM allocates an IP, registers the WireGuard peer, updates nftables
       → returns { server_pubkey, endpoint, assigned_ip,
                   allowed_ips, dns, session_expires, policy_version }
   CLI calls `wg`/wireguard-go to bring up the interface + route + DNS
   CLI ──► reports "Connected · expires 23:59 · policy v3"

3. While running
   - Refresh token/rotation before expiry → keep the session, may rotate the key
   - Long-poll / WebSocket receives policy updates → update AllowedIPs + nftables
   - If policy revokes access → force reconnect or drop the peer immediately

4. bastio disconnect
   CLI brings the interface down → DELETE /sessions → remove peer + release IP + invalidate token
```

---

## 4. Data model (PostgreSQL)

```sql
users(id, external_subject, email, display_name, status, created_at, last_login_at)
groups(id, name, source['idp'|'local'], external_id, created_at)
user_groups(user_id, group_id)
rules(id, name, priority, effect['allow'|'deny'],
      subjects_json,        -- list of user_id / group_id
      destinations_json,    -- CIDR[]
      ports_json, protocols_json,
      time_window_json, device_posture_json,
      enabled, created_at, updated_at)
peers(id, public_key UNIQUE, assigned_ip, session_id, created_at)
sessions(id, user_id, token_hash, peer_id, policy_version,
         issued_at, expires_at, revoked_at)
audit_events(id, actor_id, action, target, metadata_json, created_at)
```

**Redis:** `device_code → state (TTL 10m)`, `session_id → TTL`, `ip lease → session`, `policy cache (TTL 60s)`, rate-limit counters.

---

## 5. Policy / Rules (users & groups)

- Group source: taken from IdP claims (e.g. `groups`/`roles`) + mapped to local groups; the two can be merged.
- Evaluation: rules by `priority` (low → high), `default deny` if no allow matches.
- Result: the set `allowed_destinations[]`, `allowed_ports/protocols`, `dns`, `bandwidth/time quota`, `full_tunnel?`, `policy_version`.
- Two separate enforcement layers:
  1. **Client AllowedIPs** → decide the *path* (split tunnel): only allowed CIDRs go into the tunnel.
  2. **Server nftables** → decide the *permission*: block every packet from the client IP to a destination outside policy (mandatory, because server-side AllowedIPs does not restrict destinations).
- Policy changes: increase `policy_version`; push to clients via long-poll/WebSocket; update the nftables set immediately; audit the action.
- The admin UI (`web/admin`, served at `/ui/`) calls `POST /admin/policy/test` to simulate a decision before applying it. There is no admin CLI.

---

## 6. WireGuard data plane details

- Each session = 1 peer / 1 IP / 1 keypair, with the IP allocated from a pool (e.g. `10.42.0.0/24`).
- On the gateway, use a single `wg0` interface for all peers (easy to scale); `AllowedIPs` on the server = the `/32` of the allocated IP (to route inbound traffic to the right peer).
- Technical note: WireGuard's `AllowedIPs` only (a) accepts inbound packets whose source is in the set and (b) routes outbound packets to the peer by destination. It is not used as an ACL for traffic going from the client to resources, so nftables (or per-peer policy routing) must enforce destinations. The alternative is one interface per user with AllowedIPs = the permitted destinations, but that costs more resources, so we chose the `wg0` + nftables approach.
- The client uses `wireguard-go` (userspace, portable) or shells out to `wg`/`wg-quick` (kernel, Linux). The configuration is written to a temporary file with `0600` permissions, deleted on disconnect.
- DNS: push the `search domain` + resolver through policy; the client sets it via `resolvectl`/`scutil`/NRPT depending on the OS.
- Keepalive, MTU, roaming: default configuration; reconnects are handled when the network changes.

---

## 7. Client CLI (Go + cobra)

| Command | Behavior |
|---|---|
| `bastio login` | SSO Device Flow, stores the refresh token in the OS keychain |
| `bastio logout` | Deletes the token, revokes the session |
| `bastio connect [--dry-run] [--gateway NAME[,NAME]]` | Auth → policy → gateway selection → set up peer + route + DNS (replaces an existing session) |
| `bastio gateways [--json]` | Lists the gateways the user's policy reaches: `NAME REGION STATUS AUTO COVERS` |
| `bastio disconnect` | Brings the interface down, revokes the session, cleans up temporary files |
| `bastio status` | State, IP, session expiry, policy version, traffic counters |
| `bastio whoami` | User, groups, current permissions |
| `bastio renew` | Proactively rotate the key/session |

Administration of users/groups/rules/sessions/audit lives in the admin web UI (`/ui/`),
which uses an admin JWT obtained via the SSO device flow; there is no admin CLI.

Configuration storage: `~/.config/bastio/config.yaml` (endpoint, idp hints); secrets: keychain. Never print the private key to the terminal/logs.

---

## 8. Server API (summary)

- `POST /device/code`, `POST /token` (device flow / refresh)
- `POST /sessions` (pubkey) → session config
- `GET /sessions/current`, `DELETE /sessions/current`
- `GET /policy` + `GET /policy/stream` (long-poll/WS)
- `GET /ui/` (admin web UI, static) and `POST /admin/login` (exchanges a Bastio access token for an admin JWT; only users in the IdP group `bastio-admins`).
- Admin (`Authorization: Bearer <admin JWT>`): CRUD `/users`, `/groups`, `/rules`, `/sessions`, `/audit`, `POST /policy/test`. Shared tokens are not supported.

---

## 9. Security

- TLS required; short-lived tokens, rotating refresh tokens (rotation + reuse detection).
- Device code: short TTL, limited polling, bound to the user agent; brute-force protection.
- The private key is generated on the client; only the public key is sent. A session is bound to the pubkey → blocks replay.
- Check device posture (OS, client version, managed device) before granting access (optional rule).
- Revocation: remove the peer + invalidate the token + update nftables immediately; blacklist the pubkey.
- Rate limiting, audit every sensitive action, structured logs, redacted tokens.
- Least privilege for the service account running wg/nftables (capability `CAP_NET_ADMIN`).

---

## 10. Technology & repo structure

- Language: Go (server + client), which fits the WireGuard ecosystem (`wgctrl`, `wireguard-go`) and has good CLI tooling.
- Store: PostgreSQL + Redis. API: gRPC/connect-go + REST admin.
- Deploy: Docker Compose for dev; systemd unit for the gateway; configuration via file/env.
- Observability: Prometheus metrics, structured logs (zerolog), health endpoint.

```
bastio/
  cmd/bastio/          # CLI client
  cmd/bastiod/         # control plane server (+ static admin UI at /ui/)
  cmd/bastiogw/        # gateway agent
  cmd/fakeidp/      # mock IdP for E2E
  web/admin/        # admin web UI (dist committed; make build-ui)
  internal/auth/    # OIDC, device flow, token
  internal/policy/  # engine, models
  internal/peer/    # wgctrl, IPAM, nftables
  internal/api/     # handlers, grpc/proto
  internal/store/   # postgres, redis, migrations
  pkg/client/       # reusable SDK for the CLI
  deploy/           # docker-compose, systemd, nftables templates
```

---
