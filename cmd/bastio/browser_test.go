package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Only http(s) may reach a desktop opener: a file:// or javascript: URL from a
// misconfigured server/config must never be handed to the browser.
func TestOpenBrowserRejectsNonHTTPSchemes(t *testing.T) {
	t.Setenv("BROWSER", "/bin/true")
	for _, raw := range []string{"file:///etc/passwd", "javascript:alert(1)", "ftp://example.com", "not a url"} {
		if err := openBrowser(raw); err == nil {
			t.Errorf("openBrowser(%q) accepted a non-http(s) URL", raw)
		}
	}
}

func TestResolveLoginCodePrecedence(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader(" WXYZ-2345 \n"))
	var errOut bytes.Buffer
	cmd.SetErr(&errOut)

	t.Setenv("BASTIO_LOGIN_CODE", "")
	code, err := resolveLoginCode(cmd, "ABCD-EFGH")
	if err != nil || code != "ABCD-EFGH" {
		t.Fatalf("--code: %q %v", code, err)
	}
	if errOut.Len() != 0 {
		t.Fatalf("a supplied --code must not prompt: %q", errOut.String())
	}

	t.Setenv("BASTIO_LOGIN_CODE", "ENVW-2345")
	code, err = resolveLoginCode(cmd, "")
	if err != nil || code != "ENVW-2345" {
		t.Fatalf("BASTIO_LOGIN_CODE: %q %v", code, err)
	}

	t.Setenv("BASTIO_LOGIN_CODE", "")
	code, err = resolveLoginCode(cmd, "")
	if err != nil || code != "WXYZ-2345" {
		t.Fatalf("stdin: %q %v", code, err)
	}
	if !strings.Contains(errOut.String(), "Paste the code") {
		t.Fatalf("prompt missing: %q", errOut.String())
	}

	cmd.SetIn(strings.NewReader("\n"))
	if _, err := resolveLoginCode(cmd, ""); err == nil || !strings.Contains(err.Error(), "hint:") {
		t.Fatalf("empty input must fail with a hint, got %v", err)
	}
}
