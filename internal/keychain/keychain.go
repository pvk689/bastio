// Package keychain stores small secrets in the operating system credential
// store, with a permission-restricted file fallback.
package keychain

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pvk689/bastio/internal/invoker"
)

// ErrNotFound is returned by Get when no secret is stored for the given
// service and key. Errors returned by the file backend also satisfy
// errors.Is(err, os.ErrNotExist).
var ErrNotFound = errors.New("keychain: secret not found")

// fileBackend reports whether secrets must be stored in the 0600 file
// fallback instead of the desktop keyring.
//
//   - Under sudo root cannot open the invoking user's login keyring. Using the
//     file fallback in that user's config dir keeps the token with the user
//     (and readable by their own later commands), never in root's keyring.
//   - BASTIO_KEYCHAIN=file opts in explicitly, for users whose desktop keyring
//     works for them but is unreachable from root. "auto" (or unset) keeps the
//     platform default.
func fileBackend() (bool, error) {
	switch v := os.Getenv("BASTIO_KEYCHAIN"); v {
	case "", "auto":
	case "file":
		return true, nil
	default:
		return false, fmt.Errorf(`keychain: BASTIO_KEYCHAIN must be "auto" or "file", not %q`, v)
	}
	return invoker.Active() != nil, nil
}

// Set stores value under service/key. Any existing value is replaced.
func Set(service, key, value string) error {
	if err := validate(service, key); err != nil {
		return err
	}
	useFile, err := fileBackend()
	if err != nil {
		return err
	}
	if useFile {
		return setFile(service, key, value)
	}
	switch runtime.GOOS {
	case "darwin":
		return setKeychain(service, key, value)
	case "linux":
		if hasSecretTool() {
			// A secret-tool binary on PATH does not guarantee a usable
			// session keyring (e.g. headless SSH sessions). Fall back to
			// the file backend if the runtime operation fails.
			if err := setSecretTool(service, key, value); err == nil {
				return nil
			}
		}
		return setFile(service, key, value)
	case "windows":
		return setDPAPI(service, key, value)
	default:
		return setFile(service, key, value)
	}
}

// Get retrieves the value stored under service/key.
func Get(service, key string) (string, error) {
	if err := validate(service, key); err != nil {
		return "", err
	}
	useFile, err := fileBackend()
	if err != nil {
		return "", err
	}
	if useFile {
		return getFile(service, key)
	}
	switch runtime.GOOS {
	case "darwin":
		return getKeychain(service, key)
	case "linux":
		if hasSecretTool() {
			if value, err := getSecretTool(service, key); err == nil {
				return value, nil
			}
			// libsecret lookup failed or has no entry: a secret written by
			// the file fallback may still be present.
			return getFile(service, key)
		}
		return getFile(service, key)
	case "windows":
		return getDPAPI(service, key)
	default:
		return getFile(service, key)
	}
}

// Delete removes the value stored under service/key. Deleting a missing
// secret on the file backend is a no-op.
func Delete(service, key string) error {
	if err := validate(service, key); err != nil {
		return err
	}
	useFile, err := fileBackend()
	if err != nil {
		return err
	}
	if useFile {
		// Do not run secret-tool as root: it would target root's keyring, not
		// the invoking user's. The file backend is the only store we used.
		return deleteFile(service, key)
	}
	switch runtime.GOOS {
	case "darwin":
		return deleteKeychain(service, key)
	case "linux":
		if hasSecretTool() {
			// Also clear a file-backend copy: a previous write may have
			// fallen back to it when libsecret was unavailable.
			_ = deleteSecretTool(service, key)
		}
		return deleteFile(service, key)
	case "windows":
		// DPAPI ciphertext lives in a per-user file; removing it discards
		// the secret (there is no key material to clean up separately).
		return deleteFile(service, key)
	default:
		return deleteFile(service, key)
	}
}

func hasSecretTool() bool {
	_, err := exec.LookPath("secret-tool")
	return err == nil
}

func validate(service, key string) error {
	for _, part := range []string{service, key} {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("keychain: invalid service/key %q", part)
		}
		if strings.ContainsAny(part, "/\\\x00") {
			return fmt.Errorf("keychain: invalid service/key %q", part)
		}
	}
	return nil
}

// macOS Keychain. The secret is NOT passed on the command line (argv is
// visible to every local user through ps): `security -i` reads the command
// from stdin, so the value only travels over a pipe.
func setKeychain(service, key, value string) error {
	cmd := exec.Command("security", "-i")
	cmd.Stdin = strings.NewReader(securityAddCommand(service, key, value))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: security add-generic-password: %w", err)
	}
	return nil
}

// securityAddCommand builds the `security -i` stdin line. Arguments are
// double-quoted; backslash and double quote are escaped. Control characters
// (a newline would start a second command) are rejected by validate callers
// and stripped here defensively.
func securityAddCommand(service, key, value string) string {
	q := func(s string) string {
		s = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		return `"` + s + `"`
	}
	return "add-generic-password -a " + q(key) + " -s " + q(service) + " -w " + q(value) + " -U\n"
}

func getKeychain(service, key string) (string, error) {
	out, err := exec.Command("security", "find-generic-password",
		"-a", key, "-s", service, "-w").Output()
	if err != nil {
		return "", notFound(err)
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func deleteKeychain(service, key string) error {
	if err := exec.Command("security", "delete-generic-password",
		"-a", key, "-s", service).Run(); err != nil {
		return notFound(err)
	}
	return nil
}

// libsecret via secret-tool (common on Linux desktops). The value is fed on
// stdin so that it does not appear in the process argument list.
func setSecretTool(service, key, value string) error {
	cmd := exec.Command("secret-tool", "store",
		"--label="+service+"/"+key, "service", service, "key", key)
	cmd.Stdin = bytes.NewBufferString(value)
	// Do not include command output in errors: it could echo the secret.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: secret-tool store: %w", err)
	}
	return nil
}

func getSecretTool(service, key string) (string, error) {
	out, err := exec.Command("secret-tool", "lookup", "service", service, "key", key).Output()
	if err != nil {
		return "", notFound(err)
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func deleteSecretTool(service, key string) error {
	if err := exec.Command("secret-tool", "clear", "service", service, "key", key).Run(); err != nil {
		return notFound(err)
	}
	return nil
}

// Windows DPAPI. The PowerShell script is a constant: neither the secret nor
// the service/key names are interpolated into the command line. The secret is
// transported as raw UTF-8 bytes on stdin (so PowerShell's console code page
// cannot alter it) and only base64 ciphertext is written to disk. Both scripts
// are fixed strings and never echo plaintext, including on failure.
const dpapiProtectScript = `$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $path = $env:BASTIO_KEYCHAIN_FILE
    if ([string]::IsNullOrEmpty($path)) {
        [Console]::Error.WriteLine('keychain: missing secret path')
        exit 2
    }
    $input = [Console]::OpenStandardInput()
    $buffer = New-Object System.IO.MemoryStream
    $input.CopyTo($buffer)
    $plain = $buffer.ToArray()
    $cipher = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $dir = [System.IO.Path]::GetDirectoryName($path)
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllBytes($path, [System.Text.Encoding]::ASCII.GetBytes([System.Convert]::ToBase64String($cipher)))
    # Keep the ciphertext readable only by the current Windows user.
    $acl = Get-Acl -LiteralPath $path
    $acl.SetAccessRuleProtection($true, $false)
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($user, 'FullControl', 'Allow')
    $acl.SetAccessRule($rule)
    Set-Acl -LiteralPath $path -AclObject $acl
    exit 0
} catch {
    [Console]::Error.WriteLine('keychain: DPAPI protect failed')
    exit 1
}
`

const dpapiUnprotectScript = `$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $path = $env:BASTIO_KEYCHAIN_FILE
    if ([string]::IsNullOrEmpty($path)) {
        [Console]::Error.WriteLine('keychain: missing secret path')
        exit 2
    }
    $cipher = [System.Convert]::FromBase64String([System.IO.File]::ReadAllText($path).Trim())
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($cipher, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [Console]::OpenStandardOutput().Write($plain, 0, $plain.Length)
    exit 0
} catch {
    [Console]::Error.WriteLine('keychain: DPAPI unprotect failed')
    exit 1
}
`

// dpapiCommand builds the PowerShell invocation. The secret is never part of
// the argument list; the destination path is passed via the environment.
func dpapiCommand(script, path, stdin string) *exec.Cmd {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "BASTIO_KEYCHAIN_FILE="+path)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd
}

func runDPAPI(script, path, stdin string) (string, error) {
	cmd := dpapiCommand(script, path, stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Stdout carries plaintext on Get and stderr may contain context;
		// neither is safe to include in an error or a log.
		return "", fmt.Errorf("keychain: DPAPI command: %w", err)
	}
	return stdout.String(), nil
}

func setDPAPI(service, key, value string) error {
	path, err := filePath(service, key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("keychain: create directory: %w", err)
	}
	_, err = runDPAPI(dpapiProtectScript, path, value)
	return err
}

func getDPAPI(service, key string) (string, error) {
	path, err := filePath(service, key)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s/%s: %w", ErrNotFound, service, key, err)
		}
		return "", fmt.Errorf("keychain: stat secret: %w", err)
	}
	out, err := runDPAPI(dpapiUnprotectScript, path, "")
	if err != nil {
		return "", err
	}
	return out, nil
}

// Encrypted file fallback used when no system credential store is available.
// The directory is 0700 and the file is 0600; no secret is ever logged. The
// write is atomic (temp file in the same directory, fsync, rename) so a crash
// cannot leave a truncated refresh token, and the result is handed to the sudo
// invoker when root writes on a user's behalf.
func setFile(service, key, value string) error {
	path, err := filePath(service, key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := invoker.Active().MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("keychain: create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".secret-*")
	if err != nil {
		return fmt.Errorf("keychain: write secret: %w", err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		return fail(fmt.Errorf("keychain: chmod secret: %w", err))
	}
	if _, err := tmp.WriteString(value); err != nil {
		return fail(fmt.Errorf("keychain: write secret: %w", err))
	}
	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("keychain: write secret: %w", err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("keychain: write secret: %w", err)
	}
	if err := invoker.Adopt(name); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("keychain: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("keychain: write secret: %w", err)
	}
	// WriteFile kept an existing loose mode; the temp file is always 0600 and
	// the rename replaces the inode, so the mode is enforced on every write.
	return nil
}

func getFile(service, key string) (string, error) {
	path, err := filePath(service, key)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s/%s: %w", ErrNotFound, service, key, err)
		}
		return "", fmt.Errorf("keychain: read secret: %w", err)
	}
	return string(b), nil
}

func deleteFile(service, key string) error {
	path, err := filePath(service, key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keychain: delete secret: %w", err)
	}
	return nil
}

// ConfigDir returns the base user configuration directory, resolving a
// relative XDG_CONFIG_HOME to an absolute path. The CLI uses the same helper
// so that state/config files and keychain secrets live under one directory,
// even when XDG_CONFIG_HOME is relative (os.UserConfigDir rejects it).
// When XDG_CONFIG_HOME is unset, os.UserConfigDir's platform behaviour is
// preserved.
//
// Under sudo the directory belongs to the invoking user, never to root:
// `sudo bastio connect` must write the state the user's own `bastio status`
// reads afterwards.
func ConfigDir() string {
	if inv := invoker.Active(); inv != nil {
		return inv.ConfigDir
	}
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		if !filepath.IsAbs(base) {
			if abs, err := filepath.Abs(base); err == nil {
				base = abs
			}
		}
		return base
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join(os.Getenv("HOME"), ".config")
	}
	return base
}

// AdoptInvokerFiles repairs ownership of the file-fallback secret and its
// directory when they were written by an older root process. It is a no-op
// outside sudo and for missing paths.
func AdoptInvokerFiles(service, key string) {
	inv := invoker.Active()
	if inv == nil {
		return
	}
	path, err := filePath(service, key)
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	inv.AdoptIfExists(dir)
	inv.AdoptIfExists(path)
}

func filePath(service, key string) (string, error) {
	dir := ConfigDir()
	if dir == "" {
		return "", fmt.Errorf("keychain: user config dir unavailable")
	}
	return filepath.Join(dir, service, key), nil
}

func notFound(err error) error {
	// The security/secret-tool binaries do not expose a stable "not found"
	// exit code, so any failure while reading or deleting is reported as a
	// missing secret. The underlying error is kept for context, but never
	// includes a secret value.
	return fmt.Errorf("%w: %v", ErrNotFound, err)
}
