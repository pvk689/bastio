# Bastio: WireGuard + Google sign-in

[![CI](https://github.com/pvk689/bastio/actions/workflows/ci.yml/badge.svg)](https://github.com/pvk689/bastio/actions/workflows/ci.yml)
[![Security](https://github.com/pvk689/bastio/actions/workflows/security.yml/badge.svg)](https://github.com/pvk689/bastio/actions/workflows/security.yml)

Bastio is a self-hosted VPN: a WireGuard data plane, a CLI client, Google authentication over a standard OIDC authorization-code flow, and policy by user and group.

- [`docs/architecture.md`](docs/architecture.md): architecture, data model, policy design.
- [`docs/deployment.md`](docs/deployment.md): deployment from dev to production (IdP, config, control plane, gateway, client).
- [`docs/operations.md`](docs/operations.md): trying it out, administration, API.
- [`docs/auth.md`](docs/auth.md): Google login (CLI + admin UI) and connect sequence diagrams.
- [`docs/gateways.md`](docs/gateways.md): multi-gateway/region and the gateway agent.
- [`docs/ha.md`](docs/ha.md): HA control plane, reaper, compose.
- [`docs/windows.md`](docs/windows.md): Windows client (experimental; so is macOS).
- [`e2e/README.md`](e2e/README.md): runnable E2E scenarios and what is not covered.
- [`AGENTS.md`](AGENTS.md): project knowledge: decisions already made, safety invariants and how to verify.

## Features

Google login with a paste-back one-time code (no device flow, no localhost listener), token rotation/reuse detection, IPAM + WireGuard peers, a policy engine by user/local group/time, nftables enforcement, CLI client, admin web UI + admin API using JWT + an email allowlist, audit log, multi-gateway/region, and an HA control plane (reaper + readiness + 2 replicas). A user is created on first Google login with no groups (default deny) until an admin assigns one. The Linux client is the verified path (unit + E2E + data plane). The macOS/Windows clients are experimental: only cross-compiled and unit-tested for the command builders, never run on the corresponding machines (see `e2e/README.md`). Verification is `go test -race ./...`, build/cross-compile, and E2E against real Postgres/Redis + a mock IdP. There is no admin CLI; administration goes through the web UI.

See [`docs/operations.md`](docs/operations.md) and the "Quick dev" section below to try the whole flow. `cmd/fakeidp` is a mock IdP for dev/test only.

## Quick dev

```bash
make dev-up                 # postgres + redis
cp config.example.yaml config.yaml  # optional
make check                  # validate config (locally needs BASTIO_DEV_MODE=1)
make migrate                # apply migrations
make test                   # go test -race ./...
make build                  # bin/bastiod, bin/bastio, bin/bastiogw
make build-ui               # optional: rebuild web/admin/dist (already committed)
```

Create a Google OAuth client of type **Web application** with the redirect URI
`http://localhost:8080/auth/google/callback` (or `{public_url}/auth/google/callback`),
then set `BASTIO_OIDC_CLIENT_ID`/`BASTIO_OIDC_CLIENT_SECRET` and list the admin
Google addresses in `BASTIO_ADMIN_EMAILS`. Open the admin UI at
`http://localhost:8080/ui/` (or the `bastiod` origin) and press **Sign in with
Google**: the callback returns to `/ui/?login_code=…`, which the UI exchanges for
a short-lived admin JWT. See [`docs/operations.md`](docs/operations.md) §1–5.

Sign in from the CLI with `bastio login`: it opens the Google URL (or prints it with
`--no-browser`), you paste the one-time code the server shows, and the token is stored
in the OS keychain. `--code` / `BASTIO_LOGIN_CODE` makes it scriptable.

Deploy to production with pipe-to-shell (the installer asks interactively and by default
sets up full Docker: postgres + redis + 2 `bastiod` + nginx. It asks for the Google OAuth
client id/secret and the admin email allowlist, pulls the release images from GHCR,
verifies SHA-256 for downloaded artifacts, generates 0600 secrets and runs migrations; `--mode=gateway`
adds an agent to an existing cluster; see [`docs/deployment.md`](docs/deployment.md) §4):

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh
# pin a release instead of latest: BASTIO_VERSION=v0.1.0 (use sudo -E to keep it)
# client only (CLI into ~/.local/bin, no Docker, no root):
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | BASTIO_INSTALL_MODE=client BASTIO_API_URL=https://vpn.example.com sh
# PoC without a Google client: --trial runs the mock IdP (never for real data)
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh -s -- --trial
```

### Client install and update

The CLI is a single binary. Install it once; the installer puts it in `~/.local/bin`
(no root needed) or unpack `bastio-<os>-<arch>.tar.gz` and copy `bin/bastio` yourself:

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | BASTIO_INSTALL_MODE=client BASTIO_API_URL=https://vpn.example.com sh
```

After that the binary updates itself:

```bash
bastio update           # download, verify SHA-256, atomically replace the running binary
bastio update --check   # only report whether a newer release exists
bastio update --json    # one JSON object on stdout; all progress on stderr
```

It reads the latest public GitHub release (no token), compares the tag with
`bastio --version` using semver, downloads `bastio-<os>-<arch>.tar.gz` plus its
`.sha256`, verifies the digest and replaces only the executable (`state.json`,
tokens and keychain entries are not touched). It needs write permission on the
directory that holds the binary. macOS/Windows use the same command; on Windows
the running `bastio.exe` is moved to `bastio.exe.old`, which you can delete after
the command exits.

Compose files use the same images (`ghcr.io/pvk689/bastiod:${BASTIO_VERSION:-latest}`). To build from the working tree, add `-f deploy/docker-compose.build.yml`.

Environment variables all have the `BASTIO_` prefix, for example:

```bash
export BASTIO_OIDC_ISSUER=https://accounts.google.com   # default
export BASTIO_OIDC_CLIENT_ID=1234567890-abcdef.apps.googleusercontent.com
export BASTIO_OIDC_CLIENT_SECRET=...
export BASTIO_ADMIN_EMAILS=admin@example.com
export BASTIO_DATABASE_URL='postgres://bastio:bastio@localhost:5432/bastio?sslmode=disable'
```

Production validation requires an https issuer, a non-empty OIDC client secret and at
least one admin email. Everything is Google-only: the compose files and the installer
run no identity-provider container. The mock IdP (`cmd/fakeidp`) is opt-in
(`deploy/docker-compose.yml --profile trial` or `install.sh --trial`) and refuses to
serve a public host without `BASTIO_FAKEIDP_APPROVE_SECRET`.

## Layout

```
cmd/bastiod      control plane      internal/config   config + env override
cmd/bastio       client CLI         internal/store    postgres, redis, migrations
cmd/bastiogw     gateway agent      internal/policy   rule model + evaluator
cmd/fakeidp   mock IdP (test)    internal/api      admin API + JWT + UI assets
web/admin     admin web UI       docs/             architecture + guides
deploy/       docker-compose
```
