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
# client only, system-wide (CLI into /usr/local/bin, no Docker):
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
# PoC without a Google client: --trial runs the mock IdP (never for real data)
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install.sh | sudo -E sh -s -- --trial
```

### Client install and update

The CLI is a single binary, but `connect` needs `CAP_NET_ADMIN` to create the
WireGuard interface. Install it once as root into `/usr/local/bin` and run
`connect` with sudo. The installer never writes configuration, state or tokens:

```bash
curl -fsSL https://github.com/pvk689/bastio/releases/latest/download/install-client.sh | sudo sh
# pin a release: curl -fsSL .../install-client.sh | sudo BASTIO_VERSION=v0.2.1 sh
```

Then use it as your own user:

```bash
BASTIO_KEYCHAIN=file bastio login   # system install: remembered for sudo later
sudo bastio connect                 # no --preserve-env needed
bastio status                       # works without sudo afterwards
sudo bastio disconnect              # removing the WireGuard device needs root
sudo bastio update                  # replace the system binary, keeping root:root 0755
bastio update --check               # read-only check, no root needed
```

`sudo bastio connect` resolves `SUDO_USER` and uses that user's home and config
directory (`~/.config/bastio`) instead of root's; it never trusts
`XDG_CONFIG_HOME` under sudo. `state.json`, `wg.key`, `wg.conf` and the 0600
file-fallback refresh token are written inside the user's directory and handed
to `SUDO_UID:SUDO_GID`, so `bastio status`, `bastio whoami` and
`bastio update --check` work without sudo afterwards. If the invoking user
cannot be resolved, the client fails instead of writing into root's config.
`bastio login` is refused under sudo: sign in as yourself, then connect with
sudo. While a tunnel is up, `disconnect`/`logout` also need sudo; a non-root run
fails before revoking or clearing anything.

Root cannot open a desktop keyring that belongs to your session, so a system
install needs the 0600 file backend. `BASTIO_KEYCHAIN=file bastio login` records
that choice (a small marker in the config directory), and every later process,
including `sudo bastio connect` and a non-root `bastio status`, uses the same
file. If a keyring login already happened, the next `sudo bastio connect` says
exactly how to repeat it with `BASTIO_KEYCHAIN=file`. A headless login without
a usable keyring falls back to the file automatically and records it too.

On Linux, root keeps its own copy of the teardown data in `/run/bastio/<uid>/session.json`
(0600 root:root): root disconnect/logout verify the interface is WireGuard and
carries that session's key before deleting it, and never take routing
information from your writable `state.json`. Tampered state naming `eth0` or a
fake gateway is refused. macOS and Windows clients run per-user (experimental)
and have no sudo-to-root boundary; they have no `/run` record and keep the
previous teardown path.

Upgrading from the old `sudo --preserve-env=HOME ... bastio connect` flow may
leave a root-owned `~/.config/bastio`. Run one `sudo bastio status` (or
`sudo bastio connect`) with the new binary: before the command runs it hands the
config directory, `state.json`, `wg.key`, `wg.conf` and the 0600 token file back
to `SUDO_UID:SUDO_GID`. `sudo chown -R "$USER": ~/.config/bastio` does the same.
An old session has no privileged record yet: remove its device once with
`sudo ip link del wg0` and retry.

A root shell started with `sudo -i` still exports `SUDO_USER`, so bastio keeps
using that user's config; run `env -u SUDO_USER bastio ...` as root when you
really mean root's own `/root/.config/bastio`.

`bastio update` replaces only the executable. With the system install the
binary belongs to root, so running it as your user fails immediately with
`hint: run 'sudo bastio update'` (nothing is downloaded). With sudo the new
binary is `root:root 0755` and keeps the old mode; if an old copy was owned by a
normal user, it is forced back to root:root and a note explains why (a
user-writable system binary would let that user replace code root later runs).
The `~/.local/bin` per-user install from `install.sh --mode=client` still works,
but then root must find the binary in its `PATH` for `sudo bastio connect`; the
system-wide install is the supported path for sudo.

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
