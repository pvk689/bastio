# Windows client (experimental)

> Status: experimental, runtime not verified. Only the Linux client is
> verified end to end (unit + E2E + data plane). The Windows (and macOS) data
> plane is cross-compiled on Linux CI and its command builders are unit-tested
> (`internal/tunnel/hardening_test.go`), but it has not been run on a real
> Windows host. `wireguard-go`/`wintun` are not embedded and must be
> installed separately. Do not rely on it for production traffic.

The client CLI is a single Go binary (`bastio.exe`). It uses `wireguard-go` (with
the wintun adapter) plus `wg.exe` and `netsh.exe`/`route.exe` for the data
plane, and the Windows Data Protection API (DPAPI) through PowerShell for the
refresh token.

## 1. Prerequisites

- Windows 10/11 with PowerShell 5.1 or 7 (`powershell.exe` is always on the
  system path; the client invokes it with `-NoProfile -NonInteractive`).
- `wireguard-go.exe` and `wg.exe` (wireguard-tools) on `PATH`. Install both with
  your package manager (for example `winget install WireGuard.WireGuard`) or
  place the binaries in a directory that is on `PATH`, then verify:

  ```powershell
  wireguard-go -v
  wg --version
  ```

  `wireguard-go` and `wg.exe` must be discoverable from the same shell that
  runs `bastio.exe`. `wireguard-go` uses the wintun driver (wintun.dll next to
  the binary or in the system path), not a TAP adapter.
- A shell opened with Run as administrator for `connect` / `disconnect`.
  Changing an adapter address, MTU or DNS servers and adding routes requires
  elevation. `--dry-run` does not need administrator rights.

Build the client from the repository root:

```powershell
go build -o bastio.exe ./cmd/bastio
```

## 2. Usage

```powershell
.\bastio.exe login                 # open the printed Google URL, paste the code it shows
.\bastio.exe connect --dry-run     # print the commands without changing the network
.\bastio.exe connect               # bring up the tunnel (requires admin)
.\bastio.exe status
.\bastio.exe policy --dest 10.10.1.5 --port 443 --proto tcp
.\bastio.exe update                # replace this exe with the latest release
.\bastio.exe disconnect            # tear down the adapter and revoke the session
```

`bastio.exe update` verifies the release SHA-256 and replaces the binary in place.
Windows cannot overwrite a running executable, so the command first renames the old
file to `bastio.exe.old` and prints its path; delete it after the command exits. The
directory containing `bastio.exe` must be writable by the current user.

`state.json`, `wg.key` and `wg.conf` live in `%AppData%\bastio` (the per-user
config directory) with owner-only ACLs.

## 3. Keychain behaviour (DPAPI)

- `bastio.exe login` stores the refresh token with DPAPI under the CurrentUser
  scope. The token is sent to `powershell.exe` on stdin as raw UTF-8 bytes;
  it is never placed in the command line, a script string, or a log message.
- The encrypted base64 ciphertext is written to a per-user file at
  `%AppData%\bastio\<service>\<key>`; the file ACL is restricted to the current
  Windows user. Plaintext secrets are never written to disk by this package.
- `bastio.exe` decrypts the ciphertext on demand with `ProtectedData.Unprotect`
  (same `CurrentUser` scope) in a short-lived PowerShell process. A missing
  file is reported as `keychain.ErrNotFound` (also matching `os.ErrNotExist`),
  which triggers a new login.
- `disconnect` / logout delete the encrypted file. Service and key names are
  validated: `.`, `..` and names containing path separators are rejected, so a
  token cannot escape the per-user config directory.
- DPAPI is tied to the Windows user profile and machine. Tokens do not roam to
  another account or another PC; log in again on a new profile.

## 4. What the client runs

On `connect`, the Windows backend runs (in order):

```text
wireguard-go <iface>                     (started in the background; bastio waits up to 10 s for the adapter)
wg setconf <iface> <wg-format file>      (only PrivateKey/PublicKey/Endpoint/AllowedIPs/Keepalive; a
                                          temporary file is written next to wg.conf and removed after)
netsh interface ipv4 set address name=<iface> static <ip> <mask>
netsh interface ipv6 add address interface=<iface> address=<ipv6>/128
netsh interface ipv4 set subinterface <iface> mtu=<n> store=persistent
route add <endpoint-ip> mask 255.255.255.255 <orig-gateway>        (full tunnel only)
netsh interface ipv4 add route prefix=<cidr> interface=<iface> nexthop=0.0.0.0 metric=5|1 store=active
netsh interface ipv6 add route prefix=<cidr> interface=<iface> metric=5|1 store=active
netsh interface ipv4 set|add dnsservers name=<iface> ...
```

Routes are installed by interface name (not `route add ... if <name>`, which
needs an interface index). A full tunnel (`0.0.0.0/0`) also routes `::/0` into
the tunnel even when the server did not send an IPv6 default: IPv6 is then
dropped inside the tunnel instead of leaking through the physical adapter. The
original default gateway and endpoint IPs are saved in `state.json` so teardown
can delete the endpoint host route.

On `disconnect`:

```text
route delete <endpoint-ip>
netsh interface set interface <iface> admin=disable
```

Routes installed by name disappear with the adapter. Dry-run prints the commands
to stdout and executes none of them.

## 5. Known limitations

- Not verified on Windows. In particular: whether `wireguard-go` keeps running
  after `bastio.exe` exits, whether the adapter name is accepted, and `netsh`
  behaviour per Windows version are untested. `wireguard-go` is not stopped by
  `disconnect` (the adapter is disabled; remove the process/adapter manually if
  needed).
- Only IPv4 addresses and DNS are configured on the adapter; the IPv6 address is
  added, but IPv6 resolvers are ignored.
- Route metrics: the full-tunnel default uses metric 1; adjust manually if
  another VPN takes precedence.
- Interface names from the control plane are validated (`^[A-Za-z0-9_][A-Za-z0-9_.=+-]{0,14}$`).
- DNS is set on the adapter only; applications ignoring interface DNS may still use
  the LAN resolver.
- No automatic reconnect or cleanup after sleep, adapter removal or an unclean
  shutdown. Run `bastio.exe disconnect` (works even when the session expired) and reconnect.
- The CLI has no Windows service / GUI: it runs in the user's console session
  and needs an elevated console for network changes.

## 6. macOS (experimental)

Same status. The backend uses `wireguard-go utunN` (the kernel only accepts
`utun[0-9]+`; the client uses `utun200`, `utun201`, ...), a wg-format `wg setconf`
file, `ifconfig`, `route`, and `networksetup` for DNS on the service of the
default-route device (override with `BASTIO_NETWORK_SERVICE`). Teardown restores the
saved default gateway/DNS, removes the endpoint host route, brings the interface
down and removes `/var/run/wireguard/<utunN>.sock` (which makes `wireguard-go`
exit). The refresh token is passed to `security -i` on stdin, not argv.
