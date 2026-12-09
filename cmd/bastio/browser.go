package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// errNoBrowserOpener reports that no known way to open a URL was found. It is
// not fatal: login prints the URL and code instead and keeps polling.
var errNoBrowserOpener = errors.New("no browser opener found")

// browserEnv isolates everything the browser handoff touches, so tests can
// run without a real browser, PATH or /proc.
type browserEnv struct {
	goos     string
	getenv   func(string) string
	lookPath func(string) (string, error)
	readFile func(string) ([]byte, error)
	start    func(name string, args ...string) error
}

// systemBrowserEnv returns the real implementation used by `bastio login`.
func systemBrowserEnv() browserEnv {
	return browserEnv{
		goos:     runtime.GOOS,
		getenv:   os.Getenv,
		lookPath: exec.LookPath,
		readFile: os.ReadFile,
		start: func(name string, args ...string) error {
			// Start, never Run: the browser may stay open for the whole
			// device flow and must not hold login hostage. Its output is
			// discarded so it cannot pollute the CLI's streams.
			cmd := exec.Command(name, args...)
			if err := cmd.Start(); err != nil {
				return err
			}
			return cmd.Process.Release()
		},
	}
}

// verificationURL builds the URL a browser should open for the device flow.
// The IdP's verification_uri_complete already contains the code, so it wins;
// otherwise the user code is appended to verification_uri as a query
// parameter. Only http(s) URLs are ever opened (see browserArgs).
func verificationURL(verificationURI, verificationURIComplete, userCode string) string {
	if verificationURIComplete != "" {
		return verificationURIComplete
	}
	if verificationURI == "" {
		return ""
	}
	u, err := url.Parse(verificationURI)
	if err != nil {
		return verificationURI
	}
	if userCode != "" {
		q := u.Query()
		q.Set("user_code", userCode)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// checkOpenableURL rejects anything but an absolute http(s) URL. The server's
// verification URI is trusted, but the CLI still refuses to hand other
// schemes to the OS opener.
func checkOpenableURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid verification URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("refusing to open a %q URL: only http and https are allowed", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("verification URL has no host")
	}
	return nil
}

// browserArgs returns the argv of the first available opener, with the URL as
// one argument (never a shell string). Order: $BROWSER, xdg-open, wslview on
// WSL, open on macOS, then the WSL fallbacks cmd.exe and powershell.exe.
func browserArgs(rawURL string, env browserEnv) ([]string, error) {
	if err := checkOpenableURL(rawURL); err != nil {
		return nil, err
	}
	exists := func(name string) bool {
		if name == "" {
			return false
		}
		_, err := env.lookPath(name)
		return err == nil
	}
	if browser := strings.TrimSpace(env.getenv("BROWSER")); browser != "" {
		// $BROWSER is a command line ("firefox --new-window"), not a shell
		// script: split it and exec it directly, so no shell expands it.
		parts := strings.Fields(browser)
		if exists(parts[0]) {
			return append(parts, rawURL), nil
		}
	}
	if exists("xdg-open") {
		return []string{"xdg-open", rawURL}, nil
	}
	wsl := isWSL(env)
	if wsl && exists("wslview") {
		return []string{"wslview", rawURL}, nil
	}
	// os.Open on macOS; gate on the OS because other systems may ship a
	// different `open` binary.
	if env.goos == "darwin" && exists("open") {
		return []string{"open", rawURL}, nil
	}
	if wsl {
		if exists("cmd.exe") {
			// start's first argument is the window title. Passing an empty
			// title keeps a URL containing & from being read as the title.
			return []string{"cmd.exe", "/c", "start", "", rawURL}, nil
		}
		if exists("powershell.exe") {
			// Single-quote the URL inside the Start-Process command so
			// PowerShell's parser cannot treat & or ; in it as syntax.
			quoted := "'" + strings.ReplaceAll(rawURL, "'", "''") + "'"
			return []string{"powershell.exe", "-NoProfile", "-Command", "Start-Process " + quoted}, nil
		}
	}
	return nil, errNoBrowserOpener
}

// isWSL reports whether the CLI runs inside Windows Subsystem for Linux.
func isWSL(env browserEnv) bool {
	if env.getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	version, err := env.readFile("/proc/version")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(version)), "microsoft")
}

// openBrowserURL starts the first available opener for rawURL. It returns as
// soon as the process is started, so a browser that never exits does not
// delay login.
func openBrowserURL(rawURL string, env browserEnv) error {
	argv, err := browserArgs(rawURL, env)
	if err != nil {
		return err
	}
	return env.start(argv[0], argv[1:]...)
}

// isTerminal reports whether w is an interactive terminal. Pipes, files
// (redirected output in CI or E2E) and test buffers are not, which keeps the
// browser closed for non-interactive runs.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// browserDisabledByEnv reads BASTIO_NO_BROWSER. Any value except empty, 0,
// false, no or off disables the browser (BASTIO_NO_BROWSER=1 is the
// documented form).
func browserDisabledByEnv(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv("BASTIO_NO_BROWSER"))) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}
