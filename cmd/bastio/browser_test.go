package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// fakeBrowserEnv builds a browserEnv with a fixed PATH, environment and
// /proc/version, and records every start call instead of launching anything.
func fakeBrowserEnv(goos string, path []string, vars map[string]string, procVersion string) (browserEnv, *[][]string) {
	found := make(map[string]bool, len(path))
	for _, name := range path {
		found[name] = true
	}
	started := &[][]string{}
	env := browserEnv{
		goos: goos,
		getenv: func(key string) string {
			return vars[key]
		},
		lookPath: func(name string) (string, error) {
			if found[name] {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
		readFile: func(string) ([]byte, error) {
			if procVersion == "" {
				return nil, errors.New("no /proc/version")
			}
			return []byte(procVersion), nil
		},
		start: func(name string, args ...string) error {
			*started = append(*started, append([]string{name}, args...))
			return nil
		},
	}
	return env, started
}

func TestVerificationURLPrefersComplete(t *testing.T) {
	got := verificationURL("https://idp/device", "https://idp/device?user_code=ABCD-1234", "ABCD-1234")
	if got != "https://idp/device?user_code=ABCD-1234" {
		t.Fatalf("verificationURL = %q, want the IdP's complete URI", got)
	}
}

func TestVerificationURLAddsEncodedUserCode(t *testing.T) {
	got := verificationURL("https://idp/device", "", "AB CD+X/Y")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse %q: %v", got, err)
	}
	if u.Query().Get("user_code") != "AB CD+X/Y" {
		t.Fatalf("user_code round trip = %q (url %q)", u.Query().Get("user_code"), got)
	}
	if !strings.Contains(got, "user_code=AB+CD%2BX%2FY") {
		t.Fatalf("user code is not query-escaped: %q", got)
	}
}

func TestVerificationURLKeepsExistingQuery(t *testing.T) {
	got := verificationURL("https://idp/device?realm=bastio", "", "ABCD")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse %q: %v", got, err)
	}
	if u.Query().Get("realm") != "bastio" || u.Query().Get("user_code") != "ABCD" {
		t.Fatalf("query lost: %q", got)
	}
}

func TestVerificationURLEmpty(t *testing.T) {
	if got := verificationURL("", "", "ABCD"); got != "" {
		t.Fatalf("verificationURL = %q, want empty", got)
	}
}

func TestBrowserArgsSelection(t *testing.T) {
	const rawURL = "https://idp/realms/bastio/device?user_code=ABCD-1234&x=1"
	wslVersion := "Linux version 5.15.153.1-microsoft-standard-WSL2"
	for _, tc := range []struct {
		name    string
		goos    string
		path    []string
		vars    map[string]string
		proc    string
		want    []string
		wantErr bool
	}{
		{
			name: "BROWSER wins and is split without a shell",
			goos: "linux",
			path: []string{"/opt/firefox", "xdg-open"},
			vars: map[string]string{"BROWSER": "/opt/firefox --new-window"},
			want: []string{"/opt/firefox", "--new-window", rawURL},
		},
		{
			name: "missing BROWSER falls back to xdg-open",
			goos: "linux",
			path: []string{"xdg-open", "wslview"},
			vars: map[string]string{"BROWSER": "/opt/missing"},
			proc: wslVersion,
			want: []string{"xdg-open", rawURL},
		},
		{
			name: "wslview on WSL when xdg-open is absent",
			goos: "linux",
			path: []string{"wslview"},
			vars: map[string]string{"WSL_DISTRO_NAME": "Ubuntu"},
			want: []string{"wslview", rawURL},
		},
		{
			name: "WSL detected from /proc/version",
			goos: "linux",
			path: []string{"wslview"},
			proc: "Linux version 4.4.0-19041-Microsoft",
			want: []string{"wslview", rawURL},
		},
		{
			name: "open on macOS",
			goos: "darwin",
			path: []string{"open"},
			want: []string{"open", rawURL},
		},
		{
			name:    "open is macOS-only",
			goos:    "linux",
			path:    []string{"open"},
			wantErr: true,
		},
		{
			name: "cmd.exe start on WSL without wslview",
			goos: "linux",
			path: []string{"cmd.exe", "powershell.exe"},
			vars: map[string]string{"WSL_DISTRO_NAME": "Debian"},
			want: []string{"cmd.exe", "/c", "start", "", rawURL},
		},
		{
			name: "powershell Start-Process last on WSL",
			goos: "linux",
			path: []string{"powershell.exe"},
			vars: map[string]string{"WSL_DISTRO_NAME": "Debian"},
			want: []string{"powershell.exe", "-NoProfile", "-Command", "Start-Process '" + rawURL + "'"},
		},
		{
			name:    "no opener",
			goos:    "linux",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, started := fakeBrowserEnv(tc.goos, tc.path, tc.vars, tc.proc)
			argv, err := browserArgs(rawURL, env)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("browserArgs = %v, want an error", argv)
				}
				if len(*started) != 0 {
					t.Fatalf("something was started on error: %v", *started)
				}
				return
			}
			if err != nil {
				t.Fatalf("browserArgs: %v", err)
			}
			if strings.Join(argv, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("argv = %q, want %q", argv, tc.want)
			}
			for _, arg := range argv[:len(argv)-1] {
				if strings.Contains(arg, rawURL) {
					t.Fatalf("URL is not a single separate argument: %q", argv)
				}
			}
		})
	}
}

func TestBrowserArgsRejectsNonHTTPURLs(t *testing.T) {
	env, started := fakeBrowserEnv("linux", []string{"xdg-open"}, nil, "")
	for _, rawURL := range []string{
		"javascript:alert(1)",
		"file:///etc/passwd",
		"ftp://idp/device",
		"/device",
		"https://",
	} {
		if argv, err := browserArgs(rawURL, env); err == nil {
			t.Errorf("browserArgs(%q) = %v, want an error", rawURL, argv)
		}
	}
	if len(*started) != 0 {
		t.Fatalf("a non-http URL was started: %v", *started)
	}
}

func TestOpenBrowserURLStartsOpenerOnce(t *testing.T) {
	const rawURL = "https://idp/device?user_code=ABCD"
	env, started := fakeBrowserEnv("linux", []string{"xdg-open"}, nil, "")
	if err := openBrowserURL(rawURL, env); err != nil {
		t.Fatalf("openBrowserURL: %v", err)
	}
	if len(*started) != 1 {
		t.Fatalf("start calls = %v, want one", *started)
	}
	got := (*started)[0]
	if len(got) != 2 || got[0] != "xdg-open" || got[1] != rawURL {
		t.Fatalf("started %q", got)
	}
}

func TestOpenBrowserURLReportsStartError(t *testing.T) {
	env, _ := fakeBrowserEnv("linux", []string{"xdg-open"}, nil, "")
	boom := errors.New("boom")
	env.start = func(string, ...string) error { return boom }
	if err := openBrowserURL("https://idp/device", env); !errors.Is(err, boom) {
		t.Fatalf("openBrowserURL = %v, want boom", err)
	}
}

func TestOpenBrowserURLNoOpener(t *testing.T) {
	env, _ := fakeBrowserEnv("linux", nil, nil, "")
	if err := openBrowserURL("https://idp/device", env); !errors.Is(err, errNoBrowserOpener) {
		t.Fatalf("openBrowserURL = %v, want errNoBrowserOpener", err)
	}
}

func TestIsWSL(t *testing.T) {
	for _, tc := range []struct {
		name string
		vars map[string]string
		proc string
		want bool
	}{
		{"distro name", map[string]string{"WSL_DISTRO_NAME": "Ubuntu"}, "", true},
		{"proc version", nil, "Linux version 5.15.153.1-microsoft-standard-WSL2", true},
		{"proc version uppercase", nil, "Linux ... Microsoft ...", true},
		{"plain linux", nil, "Linux version 6.1.0-generic", false},
		{"nothing readable", nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := fakeBrowserEnv("linux", nil, tc.vars, tc.proc)
			if got := isWSL(env); got != tc.want {
				t.Fatalf("isWSL = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBrowserDisabledByEnv(t *testing.T) {
	for value, want := range map[string]bool{
		"":         false,
		"0":        false,
		"false":    false,
		"no":       false,
		"1":        true,
		"true":     true,
		"yes":      true,
		"on":       true,
		" 1 ":      true,
		"anything": true,
	} {
		getenv := func(key string) string {
			if key == "BASTIO_NO_BROWSER" {
				return value
			}
			return ""
		}
		if got := browserDisabledByEnv(getenv); got != want {
			t.Errorf("browserDisabledByEnv(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestIsTerminalRejectsPipesAndBuffers(t *testing.T) {
	if isTerminal(&bytes.Buffer{}) {
		t.Fatal("a bytes.Buffer must not be treated as a terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(w) {
		t.Fatal("a pipe must not be treated as a terminal")
	}
}

// loginDeviceServer serves one device flow that succeeds on the first poll.
// complete is the verification_uri_complete value; empty means the IdP (or an
// old server) does not provide it.
func loginDeviceServer(t *testing.T, complete, userCode string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/device/code":
			body := fmt.Sprintf(`{"device_code":"dc","user_code":%q,"verification_uri":"http://idp/device",`+
				`"interval":1000000000,"expires_in":600}`, userCode)
			if complete != "" {
				body = fmt.Sprintf(`{"device_code":"dc","user_code":%q,"verification_uri":"http://idp/device",`+
					`"verification_uri_complete":%q,"interval":1000000000,"expires_in":600}`, userCode, complete)
			}
			_, _ = io.WriteString(w, body)
		case "/token":
			_, _ = io.WriteString(w, `{"access_token":"at","refresh_token":"rt","expires_in":3600,`+
				`"user":{"user_id":"u1","email":"alice@example.com","groups":["bastio-admins"]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func testLoginHooks(tty bool, env map[string]string, opened *[]string, openErr error) loginHooks {
	return loginHooks{
		open: func(rawURL string) error {
			*opened = append(*opened, rawURL)
			return openErr
		},
		isTTY: func(io.Writer) bool { return tty },
		getenv: func(key string) string {
			return env[key]
		},
	}
}

func runLogin(t *testing.T, hooks loginHooks, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := newLoginCmd(hooks)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestLoginOpensVerificationURIComplete(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD-1234", "ABCD-1234")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	stdout, stderr, err := runLogin(t, testLoginHooks(true, nil, &opened, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 || opened[0] != "http://idp/device?user_code=ABCD-1234" {
		t.Fatalf("browser opened with %v", opened)
	}
	if !strings.Contains(stderr, "Opening the browser to sign in...") {
		t.Errorf("no browser progress line: %q", stderr)
	}
	if !strings.Contains(stderr, "http://idp/device?user_code=ABCD-1234") || !strings.Contains(stderr, "ABCD-1234") {
		t.Errorf("URL/code fallback missing from stderr: %q", stderr)
	}
	if !strings.Contains(stdout, "Logged in: alice@example.com") {
		t.Errorf("result missing from stdout: %q", stdout)
	}
	if strings.Contains(stdout, "Open ") {
		t.Errorf("progress leaked into stdout: %q", stdout)
	}
}

func TestLoginBuildsURLWhenCompleteIsMissing(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "", "AB CD+EF")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	_, stderr, err := runLogin(t, testLoginHooks(true, nil, &opened, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := "http://idp/device?user_code=AB+CD%2BEF"
	if len(opened) != 1 || opened[0] != want {
		t.Fatalf("browser opened with %v, want %q", opened, want)
	}
	if !strings.Contains(stderr, want+" and enter the code: AB CD+EF") {
		t.Errorf("fallback line = %q", stderr)
	}
}

func TestLoginNoBrowserFlag(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD", "ABCD")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	_, stderr, err := runLogin(t, testLoginHooks(true, nil, &opened, nil), "--no-browser")
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 {
		t.Fatalf("browser opened despite --no-browser: %v", opened)
	}
	if !strings.Contains(stderr, "Open http://idp/device?user_code=ABCD and enter the code: ABCD") {
		t.Errorf("URL/code not printed: %q", stderr)
	}
}

func TestLoginNoBrowserEnv(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD", "ABCD")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	_, _, err := runLogin(t, testLoginHooks(true, map[string]string{"BASTIO_NO_BROWSER": "1"}, &opened, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 {
		t.Fatalf("browser opened despite BASTIO_NO_BROWSER=1: %v", opened)
	}
}

func TestLoginNonTTYDoesNotOpenBrowser(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD", "ABCD")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	stdout, stderr, err := runLogin(t, testLoginHooks(false, nil, &opened, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 {
		t.Fatalf("browser opened for a non-interactive run: %v", opened)
	}
	if !strings.Contains(stderr, "Open http://idp/device?user_code=ABCD and enter the code: ABCD") {
		t.Errorf("URL/code not printed: %q", stderr)
	}
	if !strings.Contains(stdout, "Logged in") {
		t.Errorf("login result missing: %q", stdout)
	}
}

func TestLoginJSONKeepsStdoutPureAndSkipsBrowser(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD", "ABCD")
	t.Setenv("BASTIO_API_URL", ts.URL)
	oldJSON := jsonOutput
	jsonOutput = true
	defer func() { jsonOutput = oldJSON }()
	var opened []string
	stdout, stderr, err := runLogin(t, testLoginHooks(true, nil, &opened, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 {
		t.Fatalf("browser opened with --json: %v", opened)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not a single JSON object: %q (%v)", stdout, err)
	}
	if got["logged_in"] != true || got["user"] != "alice@example.com" {
		t.Fatalf("login JSON = %v", got)
	}
	if strings.Contains(stdout, "Open ") || strings.Contains(stdout, "Opening the browser") {
		t.Fatalf("progress leaked into stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "Open http://idp/device?user_code=ABCD and enter the code: ABCD") {
		t.Errorf("URL/code missing from stderr: %q", stderr)
	}
}

func TestLoginOpenerFailureStillLogsIn(t *testing.T) {
	cliEnv(t)
	ts := loginDeviceServer(t, "http://idp/device?user_code=ABCD", "ABCD")
	t.Setenv("BASTIO_API_URL", ts.URL)
	var opened []string
	stdout, stderr, err := runLogin(t, testLoginHooks(true, nil, &opened, errors.New("xdg-open: exit 3")))
	if err != nil {
		t.Fatalf("an opener failure must not fail login: %v", err)
	}
	if len(opened) != 1 {
		t.Fatalf("opener not attempted: %v", opened)
	}
	if !strings.Contains(stderr, "warning: could not open the browser: xdg-open: exit 3") {
		t.Errorf("warning missing: %q", stderr)
	}
	if !strings.Contains(stderr, "Open http://idp/device?user_code=ABCD and enter the code: ABCD") {
		t.Errorf("URL/code fallback missing: %q", stderr)
	}
	if !strings.Contains(stdout, "Logged in:") {
		t.Errorf("login did not complete: %q", stdout)
	}
}

func TestLoginHelpListsNoBrowser(t *testing.T) {
	flag := loginCmd().Flags().Lookup("no-browser")
	if flag == nil {
		t.Fatal("login has no --no-browser flag")
	}
	if flag.DefValue != "false" {
		t.Fatalf("--no-browser default = %q", flag.DefValue)
	}
	if !strings.Contains(flag.Usage, "browser") {
		t.Fatalf("--no-browser usage = %q", flag.Usage)
	}
}
