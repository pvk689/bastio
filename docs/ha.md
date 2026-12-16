# HA control plane (example)

`deploy/docker-compose.ha.yml` shows how to run the Bastio control plane as two
identical, stateless replicas behind nginx, backed by one PostgreSQL database
and one Redis instance. It is an example topology, not a turnkey production
installation (see [What still needs external work](#what-still-needs-external-work)).

```bash
# from the repository root
export BASTIO_ADMIN_JWT_SECRET="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.ha.yml up -d      # pulls ghcr.io/pvk689/bastiod:${BASTIO_VERSION:-latest}
curl -fsS http://localhost:8080/healthz   # {"status":"ok"}
curl -fsS http://localhost:8080/readyz    # {"status":"ready"} only while PG + Redis answer
```

The admin console is served at `/ui/` by each replica (static assets). Admin
access is a Google login (`context=ui`) followed by `POST /admin/login`; there
is no shared admin token and no admin CLI. Only addresses in the case-insensitive
`BASTIO_ADMIN_EMAILS` allowlist can obtain a JWT, and every request re-checks the
user's current email.

Both replicas run `store.Migrate` on startup. Migrations are idempotent and
advisory-lock protected, so concurrent starts are safe.

## Required environment

The compose file reads these from the shell or a `.env` file and passes them to
both replicas:

| Variable | Example | Purpose |
| --- | --- | --- |
| `BASTIO_POSTGRES_PASSWORD` | *(random secret)* | Password of the bundled `postgres` service and of the default DSN. Required by the example file; bastiod rejects an empty or well-known password (`bastio`, `postgres`, ...) outside dev mode. |
| `BASTIO_DATABASE_URL` | `postgres://bastio:<password>@postgres:5432/bastio?sslmode=disable` | Shared Postgres DSN (sessions, users, rules, audit). Overrides the default that points at the bundled service; the bundled `postgres` still needs `BASTIO_POSTGRES_PASSWORD` (remove that service when you use a managed database). |
| `BASTIO_REDIS_ADDR` | `redis:6379` | Shared Redis address (OIDC state, one-time login codes, token index, IP leases). |
| `BASTIO_REDIS_DB` | `0` | Redis DB index; E2E uses `2` so it never collides with a dev control plane. |
| `BASTIO_ADMIN_JWT_SECRET` | *(random secret)* | HS256 key for short-lived admin JWTs. Required: the compose file refuses to start until it is set, and all replicas must use the same value. |
| `BASTIO_ADMIN_EMAILS` | `admin@example.com,ops@example.com` | Case-insensitive Google email allowlist allowed to mint an admin JWT. Required by the compose file; all replicas must share it. |
| `BASTIO_OIDC_CLIENT_ID` | `1234567890-abcdef.apps.googleusercontent.com` | Google OAuth **Web application** client id. Required by the compose file. |
| `BASTIO_OIDC_CLIENT_SECRET` | *(Google client secret)* | Client secret for the same web client. Required by the compose file; there is no default. |
| `BASTIO_ADMIN_TTL` | `1h` | Admin JWT lifetime. |
| `BASTIO_SERVER_PUBLIC_URL` | `https://bastio.example.com` | Must be `https` (production validation). The compose file defaults to a placeholder; set the real URL. |
| `BASTIO_EMBEDDED_DATAPLANE` | `0` | `0` (compose default) runs the replicas as a pure control plane: no WireGuard/nftables inside bastiod, tunnels live on `bastiogw` gateways, and production validation stays on. Destinations no gateway covers get `503 no_gateway`. |
| `BASTIO_DEV_MODE` | `0` | `1` is a local demo only: fake WireGuard + noop firewall and every production check skipped. Do not set it for real deployments. |
| `BASTIO_HA_BIND` | `127.0.0.1` | Host address nginx publishes `8080` on; the plaintext port is only for a TLS-terminating proxy on the same host. |
| `BASTIO_HA_PORT` | `8080` | Host port nginx publishes (the container port stays `8080`). |
| `BASTIO_VERSION` | `latest` | Release tag of the `bastiod` image (`ghcr.io/pvk689/bastiod`). |
| `BASTIO_TRUSTED_PROXIES` | docker ranges (compose) | Proxies whose `X-Forwarded-For` is believed for per-IP rate limiting (right-most untrusted entry). nginx overwrites `X-Forwarded-For` with `$remote_addr`; without this variable every client behind nginx shares one bucket. Narrow it to the compose network subnet when known; behind another proxy/LB enable nginx `real_ip`. |
| `BASTIO_TLS_UPSTREAM` | `1` (compose) | Set to `1` only when a trusted TLS-terminating proxy sits in front of each replica. Without it, a non-dev replica must have `BASTIO_TLS_CERT`/`BASTIO_TLS_KEY`. Rate-limit counters and IP leases already live in the shared Redis. |
| `BASTIO_METRICS_ADDR` | unset (disabled) | Optional per-replica scrape listener; only explicit loopback IP:port is accepted. Never publish or proxy it through nginx. |

For a local Prometheus process on the same host/namespace, set
`BASTIO_METRICS_ADDR=127.0.0.1:9090` on each replica and scrape that replica
directly. In Docker, container loopback is not the host loopback: do not publish
the port just to make scraping work. Use a local sidecar or a deliberately
secured host-local tunnel. Metrics are snapshots: session/peer counts are shared
database totals and duplicate on every replica; do not sum them. Gateway health
is each replica's view and is also not an additive count. Scrapes fail with 503
if Postgres/gateway snapshot reads fail or exceed the 3-second deadline.
Maintenance, lease, and reaper failure metrics are process-local counters and
must be inspected per replica (never summed as fleet-wide totals).

`BASTIO_OIDC_ISSUER` defaults to `https://accounts.google.com`. The compose file
refuses to start until `BASTIO_OIDC_CLIENT_ID`, `BASTIO_OIDC_CLIENT_SECRET` and
`BASTIO_ADMIN_EMAILS` are set. Register `{BASTIO_SERVER_PUBLIC_URL}/auth/google/callback`
in the Google client. No IdP container is started in this stack.

## Stateless replicas, shared PG/Redis

Replicas keep no session or policy state in process memory:

- Access/refresh token indexes, OIDC login state/one-time codes and IP leases live in Redis.
- Sessions (including `expires_at` / `revoked_at`), users, groups, rules and
  audit events live in PostgreSQL.
- Policy streaming (`GET /policy/stream`) reads `sessions.policy_version` from
  PostgreSQL, so a long-poll can be served by any replica.

The only local artifact is the generated WireGuard server key file
(`/data/wg0.key`); with `BASTIO_EMBEDDED_DATAPLANE=0` (or dev mode) no WireGuard
interface exists in the replica, so nothing must be shared between replicas.

No sticky sessions are needed. Every request carries its own token and is
validated against the shared stores, so nginx can send each request (and each
long-poll) to whichever replica is available. `upstream bastiod` in
`deploy/ha-nginx.conf` uses passive health checks: after two failed attempts a
replica is skipped for 10 seconds.

## Advisory-lock expiry reaper

`internal/store/reaper.go` provides:

- `ReapExpired(ctx, db, release...) (int, error)`: in one transaction it takes the
  fixed transaction-scoped advisory lock (`pg_advisory_xact_lock`, constant
  `0x4253545245415031`, "BSTREAP1") **first**, before reading anything, so two
  replicas can never both see (and both clean up) the same expired peers: the second
  blocks until the first commits and then finds nothing left. It then marks sessions with
  `revoked_at IS NULL AND expires_at < now()` as revoked, selects the peers of expired
  or revoked sessions (`FOR UPDATE`, via `peers.session_id` or `sessions.peer_id`),
  tears down each peer's data plane (`peer_remove`/`firewall_remove` to its gateway,
  or the embedded peer/firewall client) **before** deleting its row, deletes exactly the
  rows whose teardown succeeded (`DELETE ... RETURNING`), commits, and only then releases
  the leases of the rows it deleted (compare-and-delete by session owner). A peer whose
  teardown failed keeps its row and lease and is retried on the next pass. Returns the
  number of sessions revoked by this call.
- `RunReaperLoop(ctx, db, interval, release...)`: calls `ReapExpired` on each tick
  (default one minute when `interval <= 0`) and exits on `ctx.Done()`.
  `bastiod` reads the interval from `BASTIO_REAPER_INTERVAL` (e.g. `1s` in E2E).

Only counts and errors are logged, never tokens, token hashes or session IDs.

`cmd/bastiod` starts `RunReaperLoop` at startup with `BASTIO_REAPER_INTERVAL` and the
same lease-release callback used by the API, so every replica can run the loop
safely.

## Maintenance loop (reconcile + lease keep-alive)

`Server.RunMaintenance` (same interval) elects one replica per tick with a Redis
`SET NX PX` key (`bastio:maintenance:lock`) and, on the winner: (1) re-evaluates every
live peer and re-applies the firewall of those whose policy digest
(`peers.fw_digest`) changed, which opens and closes time windows without an
admin action; (2) `Ensure`s the Redis lease of every live peer for its session
(re-creating a lease lost to a Redis restart/eviction, extending it for sessions
extended by refresh). Rule/group/user changes reconcile immediately on the replica
that served the request; every replica evaluates the same database state, so the
result does not depend on which one runs.

On start, each bastiod with the embedded data plane resyncs its firewall and WireGuard
peers from the database (`Server.SyncEmbedded`) before serving.

## Health and readiness

- Each replica serves `GET /healthz` → `{"status":"ok"}` (a cheap process-level
  liveness check that does not probe PG/Redis).
- nginx proxies `/healthz` to the upstream group, so it returns 200 only while
  at least one replica is reachable.
- nginx proxies `GET /readyz` to a replica (bastiod pings PostgreSQL and Redis), so the
  load balancer sees "not ready" when the backends or their dependencies are down.
  It must never be a constant 200.
- PostgreSQL and Redis have Compose healthchecks, and both replicas wait for
  them via `depends_on: condition: service_healthy`.

Container orchestrators should probe `/healthz` for liveness, `/readyz` for
readiness, and monitor the database/Redis separately. nginx uses passive checks
only; it does not actively poll each backend.

## Rolling upgrade

1. Pull the new image once (`BASTIO_VERSION=<tag> docker compose -f deploy/docker-compose.ha.yml pull`).
   To build from the working tree instead, add `-f deploy/docker-compose.build.yml` and use `build`.
2. Recreate one replica at a time:
   `docker compose -f deploy/docker-compose.ha.yml up -d --no-deps bastiod-1`,
   wait for `/healthz`, then repeat for `bastiod-2`.
3. `bastiod` handles `SIGTERM` with a bounded (10s) graceful HTTP shutdown, so
   in-flight requests and long-polls drain while nginx stops routing to the
   old container.

Because there are no sticky sessions, no connection state is lost when a
replica is replaced. New replicas re-run the idempotent migrations safely; for
a stricter rollout, apply migrations first with `bastiod --migrate` as a one-shot
step. Do not remove the last healthy replica before its replacement is up:
nginx OSS will otherwise return 502 during the gap.

## What still needs external work

- TLS termination: the nginx example listens on plaintext port 8080. Put a
  managed load balancer / Ingress with certificates in front, and redirect or
  reject HTTP.
- Secrets management: `BASTIO_ADMIN_JWT_SECRET` and database credentials must
  come from Vault, Kubernetes Secrets, SSM, etc., with rotation; never ship a
  weak/default secret beyond local testing. Because the JWT is a bearer
  credential for the whole admin API, terminate TLS in front of nginx and keep
  the secret identical on every replica.
- Gateway fleet: the replicas here run with `BASTIO_EMBEDDED_DATAPLANE=0`, and
  `BASTIO_DEV_MODE=1` would be fake WireGuard/noop firewall. Real
  tunnels need a Linux host with WireGuard + nftables and `CAP_NET_ADMIN`,
  stable server keys, and a coordinated IPAM/routing plan. These gateways are a
  separate fleet from the stateless control-plane replicas.
- IdP: this stack intentionally omits the IdP. Real login requires a Google OAuth
  web client and matching `BASTIO_OIDC_*` settings; admin rights come from
  `BASTIO_ADMIN_EMAILS`, not from a group.
- Shared-state HA: run PostgreSQL and Redis as managed multi-AZ services
  (or configure replication/failover, backups and monitoring) before calling
  the example highly available.
- Observability: alert on reaper errors and unusual revocation counts,
  plus API error rates and DB/Redis health; the built-in logs are counts only.
