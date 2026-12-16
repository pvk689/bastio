# Bastio architecture (a WireGuard-based VPN)

This document describes the architecture, the data model and the design decisions. Deployment/operations guides are in the other documents under `docs/`.

## 1. Goals & scope

Build the Bastio system (a self-hosted VPN) with:

- Data plane: WireGuard (kernel module) as the encryption/forwarding layer.
- Client: a CLI running on Linux/macOS/Windows, with no need to hand-write `.conf` files.
- Authentication: Google via OIDC (standard authorization code + PKCE, one confidential web client owned by the control plane). The browser finishes the login and the server shows a one-time code; the CLI/UI paste it back, so headless hosts need no localhost listener and no device-flow grant.
- Authorization: policies (rules) by **user** and **group** (local groups assigned by an admin): allow/deny by destination (CIDR), port/protocol and time window. Default deny.

Core principle: WireGuard only identifies peers by key and has no concept of a user. A control plane is therefore needed between SSO and WireGuard: authenticate the user → issue a temporary key + IP → configure the peer → apply policy. The client only holds the private key it generated itself; the server never sees the private key.

### Design assumptions
- Self-hosted deployment; supports one or several gateways (see `gateways.md`).
- Decided: **Google is the only IdP**; the control plane is a confidential OIDC web client (client id + secret in config, redirect URI `{public_url}/auth/google/callback`). Personal Gmail accounts are allowed. The RFC 8628 device flow, IdP-sourced groups and device posture were removed (see `auth.md`).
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
| **Auth Service** | OIDC client (authorization code + PKCE), state/nonce/JWKS/ID-token verification, maps `(issuer, sub)`/email → user, mints one-time login codes, issues internal access/refresh tokens and rotates refresh tokens. |
| **Policy Engine** | Manages users/groups/rules; memberships are local (admin-assigned), evaluates by priority, default deny, returns a "policy decision" (CIDR, ports, DNS, time window). |
| **Peer/IPAM Manager** | Allocates/releases /32 IPs from the pool, registers/removes peers on WireGuard (`wgctrl`), updates nftables sets, tracks expired sessions. |
| **API Gateway** | HTTPS/gRPC for clients, REST for admins. Rate limiting, TLS, auth middleware. |
| **Store** | PostgreSQL (durable data: users, groups, rules, peers, sessions, audit), Redis (OIDC state, one-time login codes, sessions, IP leases, rate-limit counters). |
| **Enforcer** | nftables/iptables on the gateway: blocks destinations outside policy, logs violations. Complements AllowedIPs (WireGuard AllowedIPs does not restrict the client's destinations; see §6). |
| **Client CLI** | SSO login, generates the keypair, requests the configuration, brings up the wg interface, shows status, disconnects, revokes. |

---

## 3. Login & connect flow

```
1. bastio login
   CLI opens {public_url}/auth/google/start?context=cli (or prints it with --no-browser)
   Auth Service stores state + PKCE (10 min) and redirects the browser to Google
   Google returns to /auth/google/callback; Auth verifies the RS256 ID token
   Auth maps (issuer, sub) + email to a user and shows a one-time code (5 min)
   CLI posts the pasted code to /auth/login → internal access+refresh tokens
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
users(id, external_subject,        -- the OIDC sub (one issuer per deployment)
      email, display_name, status, device_posture, -- legacy, no longer written
      created_at, last_login_at)
groups(id, name, source['local'], external_id, created_at)  -- 0012 converts idp → local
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

**Redis:** `oidc:state:<hash> → {context, verifier, nonce} (TTL 10m)`,
`oidc:logincode:<hash> → {user_id, context} (TTL 5m)`, access/refresh token indexes
(`access:`, `refresh:`, `refresh_used:`), `ip lease → session`, rate-limit counters.

---

## 5. Policy / Rules (users & groups)

- Group source: **local only**. Google login creates users with no groups; an admin assigns a local group via `PUT /admin/groups/{id}/members`. The assignment survives every login. Rules reference the group **name**.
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
| `bastio login [--no-browser] [--code CODE]` | Opens the Google sign-in URL, reads the pasted one-time code, stores the refresh token in the OS keychain |
| `bastio logout` | Deletes the token, revokes the session |
| `bastio connect [--dry-run] [--gateway NAME[,NAME]]` | Auth → policy → gateway selection → set up peer + route + DNS (replaces an existing session) |
| `bastio gateways [--json]` | Lists the gateways the user's policy reaches: `NAME REGION STATUS AUTO COVERS` |
| `bastio disconnect` | Brings the interface down, revokes the session, cleans up temporary files |
| `bastio status` | State, IP, session expiry, policy version, traffic counters |
| `bastio whoami` | User, groups, current permissions |
| `bastio renew` | Proactively rotate the key/session |

Administration of dashboard/users/groups/rules/sessions/gateways/audit lives in the admin web UI (`/ui/`),
which uses an admin JWT obtained from a `context=ui` Google login; there is no admin CLI.

Configuration storage: `~/.config/bastio/config.yaml` (endpoint, idp hints); secrets: keychain. Never print the private key to the terminal/logs.

---

## 8. Server API (summary)

- `GET /auth/google/start`, `GET /auth/google/callback`, `POST /auth/login` (one-time code → Bastio tokens), `POST /token` (refresh grant only)
- `POST /sessions` (pubkey) → session config
- `GET /sessions/current`, `DELETE /sessions/current`
- `GET /policy` + `GET /policy/stream` (long-poll/WS)
- `GET /ui/` (admin web UI, static) and `POST /admin/login` (exchanges a `context=ui` login code for an admin JWT; only email addresses in `BASTIO_ADMIN_EMAILS`).
- Admin (`Authorization: Bearer <admin JWT>`): `GET /dashboard` (database-wide snapshot), CRUD `/users`, `/groups`, `/rules`, `/sessions`, `/gateways`, `/audit`, `POST /policy/test`. Dashboard session/peer totals are direct unbounded PostgreSQL aggregates; gateway health uses the configured heartbeat freshness threshold and preserves admin-set offline status. Shared tokens are not supported.

---

## 9. Security

- TLS required; short-lived tokens, rotating refresh tokens (rotation + reuse detection).
- OIDC: single-use state (10 min), PKCE S256, nonce, RS256-only ID-token verification against the issuer JWKS (iss/aud/azp/exp/iat), client secret kept server-side; one-time login codes (5 min, hashed, GETDEL).
- The private key is generated on the client; only the public key is sent. A session is bound to the pubkey → blocks replay.
- Device posture was removed: no IdP issues posture claims any more and rules with a posture block are rejected. Legacy `users.device_posture` rows keep evaluating for old rules.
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
  internal/auth/    # OIDC authorization-code login, tokens
  internal/policy/  # engine, models
  internal/peer/    # wgctrl, IPAM, nftables
  internal/api/     # handlers, grpc/proto
  internal/store/   # postgres, redis, migrations
  pkg/client/       # reusable SDK for the CLI
  deploy/           # docker-compose, systemd, nftables templates
```

---
