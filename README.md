# Bastio: WireGuard + SSO

[![CI](https://github.com/pvk689/bastio/actions/workflows/ci.yml/badge.svg)](https://github.com/pvk689/bastio/actions/workflows/ci.yml)
[![Security](https://github.com/pvk689/bastio/actions/workflows/security.yml/badge.svg)](https://github.com/pvk689/bastio/actions/workflows/security.yml)

Bastio is a self-hosted VPN: a WireGuard data plane, a CLI client, SSO authentication (Keycloak/OIDC device flow), and policy by user and group.

- [`docs/architecture.md`](docs/architecture.md): architecture, data model, policy design.
- [`docs/deployment.md`](docs/deployment.md): deployment from dev to production (IdP, config, control plane, gateway, client).
- [`docs/operations.md`](docs/operations.md): trying it out, administration, API.
- [`docs/device-flow.md`](docs/device-flow.md): login/connect sequence diagrams.
- [`docs/gateways.md`](docs/gateways.md): multi-gateway/region and the gateway agent.
- [`docs/ha.md`](docs/ha.md): HA control plane, reaper, compose.
- [`docs/windows.md`](docs/windows.md): Windows client (experimental; so is macOS).
- [`e2e/README.md`](e2e/README.md): runnable E2E scenarios and what is not covered.
- [`AGENTS.md`](AGENTS.md): project knowledge: decisions already made, safety invariants and how to verify.

## Features

SSO device flow with Keycloak, token rotation/reuse detection, IPAM + WireGuard peers, a policy engine by user/group/time/posture, nftables enforcement, CLI client, admin web UI + admin API using JWT/SSO, audit log, multi-gateway/region, and an HA control plane (reaper + readiness + 2 replicas). The Linux client is the verified path (unit + E2E + data plane). The macOS/Windows clients are experimental: only cross-compiled and unit-tested for the command builders, never run on the corresponding machines (see `e2e/README.md`). Verification is `go test -race ./...`, build/cross-compile, and E2E against real Postgres/Redis + a mock IdP. There is no admin CLI; administration goes through the web UI.

See [`docs/operations.md`](docs/operations.md) and the "Quick dev" section below to try the whole flow. `cmd/fakeidp` is a mock IdP for dev/test only.

## Quick dev

```bash
make dev-up                 # postgres + redis + keycloak (:8088)
cp config.example.yaml config.yaml  # optional
make check                  # validate config (locally needs BASTIO_DEV_MODE=1)
make migrate                # apply migrations
make test                   # go test -race ./...
make build                  # bin/bastiod, bin/bastio, bin/bastiogw
make build-ui               # optional: rebuild web/admin/dist (already committed)
```

Open the admin UI at `http://localhost:8080/ui/` (or the `bastiod` origin). Log in
with the SSO device flow; the account must belong to the IdP group `bastio-admins`
(`BASTIO_ADMIN_GROUP`) to receive an admin JWT. See [`docs/operations.md`](docs/operations.md) §4–5.

Deploy to production with pipe-to-shell (the installer asks interactively and by default
sets up full Docker: postgres + redis + 2 `bastiod` + nginx. It pulls the release images from GHCR,
verifies SHA-256 for downloaded artifacts, generates 0600 secrets and runs migrations; `--mode=gateway`
adds an agent to an existing cluster; see [`docs/deployment.md`](docs/deployment.md) §4):

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh
# pin a release instead of latest: BASTIO_VERSION=v0.1.0 (use sudo -E to keep it)
# client only (CLI into ~/.local/bin, no Docker, no root):
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | BASTIO_INSTALL_MODE=client BASTIO_API_URL=https://vpn.example.com sh
```

Compose files use the same images (`ghcr.io/pvk689/bastiod:${BASTIO_VERSION:-latest}`). To build from the working tree, add `-f deploy/docker-compose.build.yml`.

Environment variables all have the `BASTIO_` prefix, for example:

```bash
export BASTIO_OIDC_ISSUER=http://localhost:8088/realms/bastio
export BASTIO_OIDC_CLIENT_ID=bastio-cli
export BASTIO_OIDC_CLIENT_SECRET=...
export BASTIO_DATABASE_URL='postgres://bastio:bastio@localhost:5432/bastio?sslmode=disable'
```

Keycloak admin: `http://localhost:8088` (`admin` / `admin`). Create the realm `bastio` and the client `bastio-cli` with Device authorization grant enabled.

## Layout

```
cmd/bastiod      control plane      internal/config   config + env override
cmd/bastio       client CLI         internal/store    postgres, redis, migrations
cmd/bastiogw     gateway agent      internal/policy   rule model + evaluator
cmd/fakeidp   mock IdP (test)    internal/api      admin API + JWT + UI assets
web/admin     admin web UI       docs/             architecture + guides
deploy/       docker-compose
```
