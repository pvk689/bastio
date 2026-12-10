package keychain

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pvk689/bastio/internal/invoker"
)

// TestWindowsDPAPICommandUsesStdin verifies that the secret is handed to the
// PowerShell process on stdin and never appears in its argument list.
func TestWindowsDPAPICommandUsesStdin(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DPAPI command builder is only used on Windows")
	}
	const secret = "s3cr3t-value-do-not-log"
	path := filepath.Join(t.TempDir(), "bastio-test", "refresh-token")

	cmd := dpapiCommand(dpapiProtectScript, path, secret)
	if len(cmd.Args) == 0 || cmd.Args[0] != "powershell.exe" {
		t.Fatalf("unexpected command: %v", cmd.Args)
	}
	argv := strings.Join(cmd.Args, " ")
	if strings.Contains(argv, secret) {
		t.Errorf("secret appears in argv: %v", cmd.Args)
	}
	if cmd.Stdin == nil {
		t.Fatal("secret was not attached to stdin")
	}
	got, err := io.ReadAll(cmd.Stdin)
	if err != nil {
		t.Fatalf("read stdin: %v", err)
	}
	if string(got) != secret {
		t.Errorf("stdin = %q, want the secret", got)
	}
	wantEnv := "BASTIO_KEYCHAIN_FILE=" + path
	found := false
	for _, env := range cmd.Env {
		if env == wantEnv {
			found = true
		}
	}
	if !found {
		t.Errorf("command env missing %q: %v", wantEnv, cmd.Env)
	}
}

func TestWindowsDPAPIScriptsNoInterpolation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DPAPI scripts are only executed on Windows")
	}
	const secret = "s3cr3t-value-do-not-log"
	for name, script := range map[string]string{
		"protect":   dpapiProtectScript,
		"unprotect": dpapiUnprotectScript,
	} {
		if strings.Contains(script, secret) || strings.Contains(script, "$secret") || strings.Contains(script, "${") {
			t.Errorf("%s script interpolates a secret: %s", name, script)
		}
		if !strings.Contains(script, "[System.Security.Cryptography.ProtectedData]") {
			t.Errorf("%s script does not use DPAPI", name)
		}
		if !strings.Contains(script, "DataProtectionScope]::CurrentUser") {
			t.Errorf("%s script does not use CurrentUser scope", name)
		}
	}
	if !strings.Contains(dpapiProtectScript, "OpenStandardInput()") {
		t.Error("protect script must read the secret from stdin")
	}
	if !strings.Contains(dpapiUnprotectScript, "OpenStandardOutput()") {
		t.Error("unprotect script must write the secret to stdout")
	}
}

func TestConfigDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "relative/config")
	abs, err := filepath.Abs("relative/config")
	if err != nil {
		t.Fatal(err)
	}
	if got := ConfigDir(); got != abs {
		t.Fatalf("ConfigDir with relative XDG_CONFIG_HOME = %q, want %q", got, abs)
	}

	const absolute = "/tmp/absolute-xdg-config"
	t.Setenv("XDG_CONFIG_HOME", absolute)
	if got := ConfigDir(); got != absolute {
		t.Fatalf("ConfigDir with absolute XDG_CONFIG_HOME = %q, want %q", got, absolute)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	want, err := os.UserConfigDir()
	if err != nil {
		t.Skip("os.UserConfigDir unavailable on this host")
	}
	if got := ConfigDir(); got != want {
		t.Fatalf("ConfigDir with unset XDG_CONFIG_HOME = %q, want os.UserConfigDir() %q", got, want)
	}
}

// TestFailingSecretToolFallsBackToFile reproduces a secret-tool binary that
// is on PATH but cannot talk to a keyring: operations must fall back to the
// file backend instead of failing login.
func TestFailingSecretToolFallsBackToFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("secret-tool is only used on Linux")
	}
	bin := t.TempDir()
	stub := filepath.Join(bin, "secret-tool")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatalf("write stub secret-tool: %v", err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	const secret = "fallback-token-value"
	if err := Set("bastio-test", "refresh-token", secret); err != nil {
		t.Fatalf("Set with unusable secret-tool: %v", err)
	}
	got, err := Get("bastio-test", "refresh-token")
	if err != nil {
		t.Fatalf("Get with unusable secret-tool: %v", err)
	}
	if got != secret {
		t.Fatalf("got %q, want %q", got, secret)
	}
	// The fallback lives next to the CLI state under the same config dir.
	path := filepath.Join(ConfigDir(), "bastio-test", "refresh-token")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file fallback was not created at %s: %v", path, err)
	}
	if err := Delete("bastio-test", "refresh-token"); err != nil {
		t.Fatalf("Delete with unusable secret-tool: %v", err)
	}
	if _, err := Get("bastio-test", "refresh-token"); err == nil {
		t.Fatal("Get after Delete succeeded, want error")
	}
}

func TestFileBackendRoundTrip(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS always uses the Keychain backend")
	}
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	// No secret-tool on PATH: force the file backend on Linux.
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)

	const (
		service = "bastio-test"
		key     = "refresh-token"
		secret  = "s3cr3t-value-do-not-log"
	)
	if err := Set(service, key, secret); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := Get(service, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != secret {
		t.Fatalf("got %q, want %q", got, secret)
	}

	path := filepath.Join(home, service, key)
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := dirInfo.Mode().Perm(); perm != 0700 {
			t.Errorf("directory permissions = %04o, want 0700", perm)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0600 {
			t.Errorf("file permissions = %04o, want 0600", perm)
		}
	}

	// Overwriting must keep the restricted permissions.
	if err := Set(service, key, "replacement"); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	fileInfo, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat file after overwrite: %v", err)
	}
	if runtime.GOOS != "windows" && fileInfo.Mode().Perm() != 0600 {
		t.Errorf("file permissions after overwrite = %04o, want 0600", fileInfo.Mode().Perm())
	}

	if err := Delete(service, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	got, err = Get(service, key)
	if err == nil {
		t.Fatalf("Get after Delete returned %q, want error", got)
	}
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after Delete error = %v, want os.ErrNotExist and ErrNotFound", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "replacement") {
		t.Errorf("error leaks a secret value: %v", err)
	}
	// Deleting a missing secret is a no-op for the file backend.
	if err := Delete(service, key); err != nil {
		t.Fatalf("Delete twice: %v", err)
	}
}

func TestFileBackendRejectsPathTraversal(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS always uses the Keychain backend")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct{ service, key string }{
		{"", "key"},
		{"../escape", "key"},
		{"service", "../escape"},
		{"service", "nested/key"},
	} {
		if err := Set(tc.service, tc.key, "value"); err == nil {
			t.Errorf("Set(%q, %q) succeeded, want validation error", tc.service, tc.key)
		}
	}
}

func TestSecretToolBackend(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("secret-tool is only used on Linux")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}

	bin := t.TempDir()
	storeDir := t.TempDir()
	script := `#!/bin/sh
set -eu
DB="$KEYCHAIN_TEST_DIR/store"
mkdir -p "$DB"
op="$1"; shift
svc=""; key=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --label=*) shift ;;
    service) svc="$2"; shift 2 ;;
    key) key="$2"; shift 2 ;;
    *) shift ;;
  esac
done
f="$DB/$(printf '%s' "$svc" | tr -c 'A-Za-z0-9' '_')_$(printf '%s' "$key" | tr -c 'A-Za-z0-9' '_')"
case "$op" in
  store) cat > "$f" ;;
  lookup) test -f "$f" && cat "$f" ;;
  clear) rm -f "$f" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "secret-tool"), []byte(script), 0700); err != nil {
		t.Fatalf("write fake secret-tool: %v", err)
	}
	t.Setenv("KEYCHAIN_TEST_DIR", storeDir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	const secret = "secret-tool-value"
	if err := Set("bastio-test", "token", secret); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := Get("bastio-test", "token")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != secret {
		t.Fatalf("got %q, want %q", got, secret)
	}
	if err := Delete("bastio-test", "token"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Get("bastio-test", "token"); err == nil {
		t.Fatal("Get after Delete succeeded, want error")
	}
}

// BASTIO_KEYCHAIN=file opts a user into the 0600 file even when a working
// desktop keyring exists (needed when root later runs `sudo bastio connect`
// and cannot open that keyring).
func TestFileBackendOverride(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("secret-tool is only used on Linux")
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "secret-tool.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$KEYCHAIN_TEST_MARK\"\ncase \"$1\" in store) cat >/dev/null ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "secret-tool"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("KEYCHAIN_TEST_MARK", marker)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("BASTIO_KEYCHAIN", "file")

	const secret = "file-only-token"
	if err := Set("bastio-test", "token", secret); err != nil {
		t.Fatal(err)
	}
	got, err := Get("bastio-test", "token")
	if err != nil || got != secret {
		t.Fatalf("Get = %q, %v", got, err)
	}
	// The keyring was never touched.
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("secret-tool was invoked with BASTIO_KEYCHAIN=file: %s", b)
	}
	path := filepath.Join(home, "bastio-test", "token")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("file fallback missing: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("mode = %04o, want 0600", fi.Mode().Perm())
	}
	if err := Delete("bastio-test", "token"); err != nil {
		t.Fatal(err)
	}
	if _, err := Get("bastio-test", "token"); err == nil {
		t.Fatal("Get after Delete succeeded")
	}
}

func TestKeychainEnvRejectsUnknownValue(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("BASTIO_KEYCHAIN", "keyring")
	if err := Set("bastio-test", "token", "x"); err == nil || !strings.Contains(err.Error(), "BASTIO_KEYCHAIN") {
		t.Fatalf("Set with an invalid BASTIO_KEYCHAIN = %v", err)
	}
	if _, err := Get("bastio-test", "token"); err == nil {
		t.Fatal("Get with an invalid BASTIO_KEYCHAIN succeeded")
	}
}

// Under sudo the file fallback (and the config directory) belongs to the
// invoking user, never to root.
func TestSudoInvokerUsesUserConfigDir(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the file fallback is not the macOS default")
	}
	base := t.TempDir()
	uid, gid := 1000, 1000
	if os.Geteuid() != 0 {
		uid, gid = os.Getuid(), os.Getgid()
	}
	ident := &invoker.Identity{User: "alice", UID: uid, GID: gid, Home: t.TempDir(), ConfigDir: base}
	invoker.SetActive(ident)
	t.Cleanup(invoker.Reset)
	// A working secret-tool must be ignored under sudo: it would be root's.
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "secret-tool.log")
	if err := os.WriteFile(filepath.Join(bin, "secret-tool"),
		[]byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$KEYCHAIN_TEST_MARK\"\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("KEYCHAIN_TEST_MARK", marker)

	if got := ConfigDir(); got != base {
		t.Fatalf("ConfigDir() = %q, want %q", got, base)
	}
	if err := Set("bastio", "refresh-token", "sudo-token"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "bastio", "refresh-token")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("secret not written to the user's config dir: %v", err)
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("secret-tool ran as root under sudo: %s", b)
	}
}

// the macOS secret travels over stdin to `security -i`, never argv,
// and quoting cannot be used to smuggle a second command.
func TestSecurityAddCommandQuoting(t *testing.T) {
	got := securityAddCommand("bastio", "refresh-token", "a\"b\\c\nadd-generic-password -w x")
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, " -U\n") {
		t.Fatalf("command must be exactly one line: %q", got)
	}
	if !strings.Contains(got, `-w "a\"b\\cadd-generic-password -w x"`) {
		t.Errorf("value not quoted/escaped as one argument: %q", got)
	}
	if !strings.HasPrefix(got, `add-generic-password -a "refresh-token" -s "bastio" -w "`) {
		t.Errorf("unexpected command: %q", got)
	}
}
