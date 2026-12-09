# SSO Device Flow & connect sequence

Decisions already made: self-hosted Keycloak, OIDC Device Authorization Grant (RFC 8628), Linux/macOS clients, split tunnel by default.

## 1. `bastio login`: Device Flow

```mermaid
sequenceDiagram
    autonumber
    participant CLI as bastio CLI
    participant API as bastiod (control plane)
    participant R as Redis
    participant DB as PostgreSQL
    participant KC as Keycloak
    participant U as User / Browser

    CLI->>API: POST /device/code {client_id}
    API->>KC: POST /realms/bastio/protocol/openid-connect/auth/device
    KC-->>API: device_code, user_code, verification_uri(_complete), expires_in, interval
    API->>R: SET device_code → pending (TTL 10m)
    API-->>CLI: user_code + verification_uri(_complete) + interval
    CLI-->>U: opens verification_uri_complete (code pre-filled); prints URL + code to stderr

    U->>KC: Login (SSO) + approve client "bastio-cli"
    KC-->>API: device_code approved (approved=true)

    loop poll every interval (5s), up to expires_in
        CLI->>API: POST /token {device_code}
        API->>R: lookup + rate-limit check
        alt not yet approved
            API->>KC: exchange device_code
            KC-->>API: authorization_pending
            API-->>CLI: 409 authorization_pending
        else approved
            API->>KC: exchange device_code
            KC-->>API: access_token, refresh_token, id_token
            API->>DB: UPSERT user(sub, email), sync groups from claim
            API->>DB: INSERT session(token_hash, expires_at)
            API->>R: SET session_id → TTL, store token_hash
            API-->>CLI: opaque access_token + refresh_token + expires_in
        end
    end

    CLI->>CLI: Store refresh_token in the OS keychain (Keychain / libsecret / DPAPI)
    Note over CLI,API: Never write tokens or private keys to logs/config files
```

Login flow security:

- `device_code` and `user_code` have a short TTL (10 minutes), and the number of polls is limited to mitigate brute force.
- The CLI generates the WG keypair at the connect step and never sends the private key to the server.
- Refresh tokens rotate (rotation + reuse detection); on detected reuse, all of the user's sessions are revoked and their peers are cleaned up immediately. An unknown/expired token gives only `invalid_grant` (nobody is revoked).
- Session 8h, refresh 30 days: each refresh extends `sessions.expires_at = now + 8h`, capped by the fixed "family" limit set at login (login + 30 days), so an active user stays for at most 30 days and then has to device-login again. A session that has been revoked (admin, logout, reaper) cannot refresh; a running tunnel needs `bastio renew`/some command to refresh before expiry (the reaper removes the peer of an expired session). The control plane extends the IP lease accordingly.
- Disabled user: device login and refresh return `403 user_disabled`.
- `verification_uri_complete` is passed through `POST /device/code` unchanged (empty when the IdP omits it). An interactive `bastio login` opens it in the browser; `--no-browser`, `BASTIO_NO_BROWSER=1`, `--json`, or redirected streams skip the browser, and the URL + code are always printed to stderr. A browser that fails to open only produces a warning; polling continues.
- Fallback: Authorization Code + PKCE via a `127.0.0.1` callback for environments where a browser runs on the same machine.

## 2. `bastio connect`: issue a peer & apply policy

```mermaid
sequenceDiagram
    autonumber
    participant CLI as bastio CLI
    participant API as bastiod
    participant DB as PostgreSQL
    participant R as Redis
    participant P as Policy Engine
    participant WG as WireGuard gateway
    participant NFT as nftables

    CLI->>CLI: Generate an ephemeral WG keypair
    CLI->>API: POST /sessions {access_token, public_key, gateways?}
    API->>R: validate session + rate limit
    API->>DB: load user + groups + gateways(destinations, auto_connect)
    API->>P: Evaluate(user, groups, rules, policy_version)
    P-->>API: allowed CIDRs, ports, protocols, DNS, full_tunnel=false
    API->>API: Gateway selection: explicit names, else auto_connect ones; unselected destinations are dropped
    API->>R: IPAM: lease /32 from 10.42.0.0/24 (TTL = session)
    API->>WG: wgctrl: add peer(pubkey, allowed_ips=[assigned /32])
    API->>NFT: update set client_ip → allowed destinations
    API->>DB: INSERT peers + sessions(policy_version)
    API-->>CLI: server_pubkey, endpoint, assigned_ip, allowed_ips, dns, expires_at

    CLI->>WG: Up interface wg0 + route allowed_ips + set DNS
    WG-->>CLI: Handshake OK
    CLI-->>User: Connected · IP · expires · policy v3

    loop while running
        API-->>CLI: policy update (long-poll / WS) → update route + nftables
        CLI->>API: renew before expires_at → rotate key/session
    end

    CLI->>API: DELETE /sessions ( disconnect )
    API->>WG: remove peer
    API->>NFT: remove IP from set
    API->>R: release IP lease + invalidate token
    API->>DB: mark revoked_at + audit event
```

> Technical note: WireGuard's `AllowedIPs` only routes packets *to* the peer and accepts packets *from* the peer whose source is in the set. It does not restrict the destinations the client accesses, so server-side policy enforcement must live in nftables (see PLAN.md §6). The `allowed_ips` returned to the client is used for split tunnel and does not replace the firewall.
