package main

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

// resolveLoginCode returns the one-time code from --code, BASTIO_LOGIN_CODE or
// an interactive prompt on stderr. Stdout stays free for the result so that
// `bastio login --json` can be piped.
func resolveLoginCode(cmd *cobra.Command, flagValue string) (string, error) {
	if code := strings.TrimSpace(flagValue); code != "" {
		return code, nil
	}
	if code := strings.TrimSpace(os.Getenv("BASTIO_LOGIN_CODE")); code != "" {
		return code, nil
	}
	fmt.Fprint(cmd.ErrOrStderr(), "Paste the code shown in your browser: ")
	line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("read login code: %w", err)
	}
	code := strings.TrimSpace(line)
	if code == "" {
		return "", fmt.Errorf("no login code entered\nhint: open the URL above, sign in, and paste the code it shows")
	}
	return code, nil
}

// openBrowser hands an http(s) URL to the first available desktop opener. The
// URL is passed as an argument vector, never through a shell, so a crafted URL
// (or BASTIO_API_URL) cannot inject commands. Only http/https is accepted: a
// file:// or javascript: URL must never reach the browser from here.
func openBrowser(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("refusing to open a %q URL", u.Scheme)
	}
	for _, candidate := range browserCandidates() {
		if len(candidate) == 0 || candidate[0] == "" {
			continue
		}
		argv := append(append([]string(nil), candidate[1:]...), rawURL)
		path, err := exec.LookPath(candidate[0])
		if err != nil {
			continue
		}
		proc := exec.Command(path, argv...)
		// Desktop openers are chatty; keep their diagnostics out of the CLI
		// output (they are not part of the result).
		proc.Stdout, proc.Stderr = io.Discard, io.Discard
		if err := proc.Start(); err != nil {
			continue
		}
		// Do not Wait: xdg-open may stay alive as long as the browser does. The
		// process is reparented; a failure after Start cannot be observed and
		// is why the URL is printed unconditionally.
		go func() { _ = proc.Wait() }()
		return nil
	}
	return fmt.Errorf("no browser opener found")
}

// browserCandidates lists opener commands in priority order. $BROWSER may carry
// arguments ("firefox --new-tab"); they are split on whitespace and executed
// directly, never by a shell.
func browserCandidates() [][]string {
	var out [][]string
	if v := strings.TrimSpace(os.Getenv("BROWSER")); v != "" {
		out = append(out, strings.Fields(v))
	}
	switch runtime.GOOS {
	case "darwin":
		out = append(out, []string{"open"})
	case "windows":
		// rundll32 resolves the default browser for an http URL without a shell.
		out = append(out, []string{"rundll32.exe", "url.dll,FileProtocolHandler"})
	default:
		out = append(out, []string{"xdg-open"})
		if isWSL() {
			// wslview (wslu) understands WSL interop; cmd.exe is the fallback.
			// The empty argument is `start`'s window title, which otherwise
			// swallows the quoted URL.
			out = append(out,
				[]string{"wslview"},
				[]string{"cmd.exe", "/c", "start", ""})
		}
	}
	return out
}

func isWSL() bool {
	b, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	v := strings.ToLower(string(b))
	return strings.Contains(v, "microsoft") || strings.Contains(v, "wsl")
}
