# Authentication (Google OIDC) & connect flow

Decisions already made: **Google is the only IdP**, a standard OIDC
authorization-code flow with PKCE owned by the Bastio server, personal Gmail
accounts allowed, Linux/macOS clients, split tunnel by default. The device
authorization grant (RFC 8628), IdP-sourced groups and device posture are gone. The admin UI uses the same flow; deployment (compose, installer) is
Google-only, with an opt-in mock IdP for trials.

## 1. `bastio login`: browser + one-time code (Firezone paste-back)

The server owns the OAuth client and the redirect URI; the CLI never receives a
Google token. The browser finishes the login, the control plane shows a
one-time code, the user pastes it into the terminal.

```mermaid
sequenceDiagram
    autonumber
    participant CLI as bastio CLI
    participant B as Browser
    participant API as bastiod (control plane)
    participant R as Redis
    participant DB as PostgreSQL
    participant G as Google (issuer)

    CLI->>B: open {public_url}/auth/google/start?context=cli
    B->>API: GET /auth/google/start?context=cli
    API->>R: SET oidc:state:<hash> {context, verifier, nonce} (TTL 10m)
    API-->>B: 302 to Google authorization_endpoint<br/>(state, nonce, PKCE S256, scope, redirect_uri)
    B->>G: Google login + consent (account picker)
    G-->>B: 302 to {public_url}/auth/google/callback?code&state
    B->>API: GET /auth/google/callback?code&state
    API->>R: GETDEL state (single use; replay finds nothing)
    API->>G: POST token_endpoint {code, redirect_uri, client_id, client_secret, code_verifier}
    G-->>API: id_token (RS256) + access_token
    API->>G: GET jwks_uri (cached; unknown kid → refetch)
    API->>API: verify signature, alg=RS256, iss, aud, azp, exp/iat±2m, nonce
    API->>DB: UPSERT user(sub, email, name); no groups, no posture
    API->>R: SET oidc:logincode:<hash> {user_id, context} (TTL 5m)
    API-->>B: HTML page: "Paste this code into the terminal: XXXX-XXXX"
    B-->>CLI: user copies the code
    CLI->>API: POST /auth/login {code}
    API->>R: GETDEL login code (single use)
    API->>DB: INSERT session(token_hash, expires_at = now+8h)
    API->>R: store access + refresh state (family limit now+30d)
    API-->>CLI: opaque access_token + refresh_token + expires_in + user
    CLI->>CLI: Store refresh_token in the OS keychain (Keychain / libsecret / DPAPI)
    Note over CLI,API: Google tokens never reach the CLI; tokens/keys never go to logs
```

Headless use: `bastio login --no-browser` only prints the URL, and
`--code <code>` / `BASTIO_LOGIN_CODE` skips the prompt
(`echo XXXX-XXXX | bastio login --no-browser`). `--json` keeps stdout to one
JSON object; the URL and prompt are written to stderr.

## 2. Admin console login (`/ui/`)

The admin UI uses the same flow with `context=ui`; nothing about it is a second
authentication path.

```mermaid
sequenceDiagram
    autonumber
    participant U as Operator browser (/ui/)
    participant API as bastiod
    participant G as Google

    U->>API: GET /auth/google/start?context=ui
    API-->>U: 302 to Google (state, PKCE, nonce)
    U->>G: Google sign-in
    G-->>U: 302 to {public_url}/auth/google/callback?code&state
    U->>API: GET /auth/google/callback
    API-->>U: 302 to {public_url}/ui/?login_code=XXXX-XXXX
    U->>U: read the code, history.replaceState strips it from the URL
    U->>API: POST /admin/login {"login_code": "..."}
    API->>API: consume the code (context must be ui), check user active + email allowlist
    API-->>U: {access_token: admin JWT, expires_in, user_id, email}
    U->>API: Authorization: Bearer <admin JWT> on every /admin/*
```

- The **Sign in with Google** button navigates to
  `{public_url}/auth/google/start?context=ui`; there is no polling loop and the
  UI never sees a Google token.
- On load the UI reads `?login_code=`, posts it to `/admin/login`, stores the
  admin JWT in `sessionStorage` (this tab only) and removes the parameter with
  `history.replaceState`, so the code does not linger in history or a shared
  link.
- `invalid_grant` = the code is unknown, expired or already used (one message on
  purpose: the server does not reveal which). `admin_forbidden` = the Google
  address is not in `BASTIO_ADMIN_EMAILS` (or the code came from the CLI).
  `user_disabled` = the account is disabled.
- The admin JWT is short-lived (`BASTIO_ADMIN_TTL`, default 1h, max 12h); there
  is no admin refresh token, so the operator signs in again when it expires.
  Every `/admin/*` request re-checks the account status and the **current** email
  allowlist, so disabling an operator or removing an address revokes access
  immediately.

Login flow security:

- **State**: 32 random bytes, stored only as a hash, single use (Redis `GETDEL`),
  10 minute TTL. A replayed callback is rejected before the token endpoint is
  called.
- **PKCE**: S256 verifier/challenge; the verifier never leaves the server and is
  sent only in the token exchange. The client secret is required too, so a
  leaked authorization code alone is useless.
- **ID token**: RS256 only (no `none`/HS256), signature verified against the
  issuer JWKS, issuer/audience/authorized-party checked, `email_verified` must
  explicitly be true, `exp`/`iat` retain 2 minutes of clock skew, and `iat` must
  precede `exp`. There is no additional maximum-age rule for otherwise valid
  tokens; the nonce must match the state entry.
- Admin JWT validation also requires a positive `iat` not in the future and
  strictly earlier than `exp`; the issued token lifetime remains bounded by
  the configured admin TTL. No additional maximum-age rule is imposed.
- **One-time code**: 8 symbols from an unambiguous alphabet, stored as a hash,
  5 minute TTL, consumed atomically, and minted for a `context=cli|ui`.
  `/admin/login` refuses any code that was not minted for `context=ui`, so a
  code pasted into a terminal can never become an admin credential.
- **User creation**: first login creates the user with no groups. Default deny
  means a new account cannot connect until an admin assigns a local group to a
  rule.
- **Admin rights**: `BASTIO_ADMIN_EMAILS`, case-insensitive, checked at
  `/admin/login` and on every `/admin/*` request against the user's current
  email. There are no IdP groups.
- **Refresh tokens** rotate (rotation + reuse detection); on detected reuse all
  of the user's sessions are revoked and their peers are cleaned up
  immediately. An unknown/expired token gives only `invalid_grant` (nobody is
  revoked).
- **Session 8h, refresh 30 days**: each refresh extends
  `sessions.expires_at = now + 8h`, capped by the fixed "family" limit set at
  login (login + 30 days), so an active user stays for at most 30 days and then
  has to sign in again. A session that has been revoked (admin, logout, reaper)
  cannot refresh; a running tunnel needs `bastio renew`/some command to refresh
  before expiry (the reaper removes the peer of an expired session). The control
  plane extends the IP lease accordingly.
- Disabled user: login and refresh return `403 user_disabled`.
- No localhost listener is opened by the CLI: the paste-back pattern works over
  SSH, in containers and in the dataplane E2E network namespaces.

## 3. `bastio connect`: issue a peer & apply policy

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
    API->>DB: load user + local groups + gateways(destinations, auto_connect)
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

> Technical note: WireGuard's `AllowedIPs` only routes packets *to* the peer and accepts packets *from* the peer whose source is in the set. It does not restrict the destinations the client accesses, so server-side policy enforcement must live in nftables (see AGENTS.md invariant 8). The `allowed_ips` returned to the client is used for split tunnel and does not replace the firewall.
