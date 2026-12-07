package store

import (
	"os"
	"testing"
)

// pgGate decides what a Postgres-backed test does with the environment:
// run against base, skip (BASTIO_TEST_PG_URL unset) or fail. CI sets
// BASTIO_TEST_PG_REQUIRED=1 so a missing URL fails instead of silently skipping.
func pgGate(getenv func(string) string) (base, action, msg string) {
	base = getenv("BASTIO_TEST_PG_URL")
	if base != "" {
		return base, "run", ""
	}
	if getenv("BASTIO_TEST_PG_REQUIRED") != "" && getenv("BASTIO_TEST_PG_REQUIRED") != "0" {
		return "", "fail", "BASTIO_TEST_PG_REQUIRED is set but BASTIO_TEST_PG_URL is empty"
	}
	return "", "skip", "BASTIO_TEST_PG_URL not set"
}

func pgBaseURL(t *testing.T) string {
	t.Helper()
	base, action, msg := pgGate(os.Getenv)
	switch action {
	case "fail":
		t.Fatal(msg)
	case "skip":
		t.Skip(msg)
	}
	return base
}

func TestPGGate(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		name   string
		env    map[string]string
		action string
	}{
		{"unset skips", map[string]string{}, "skip"},
		{"required without url fails", map[string]string{"BASTIO_TEST_PG_REQUIRED": "1"}, "fail"},
		{"required 0 skips", map[string]string{"BASTIO_TEST_PG_REQUIRED": "0"}, "skip"},
		{"url runs", map[string]string{"BASTIO_TEST_PG_URL": "postgres://x"}, "run"},
		{"url and required runs", map[string]string{"BASTIO_TEST_PG_URL": "postgres://x", "BASTIO_TEST_PG_REQUIRED": "1"}, "run"},
	}
	for _, c := range cases {
		if _, got, _ := pgGate(env(c.env)); got != c.action {
			t.Errorf("%s: action %q, want %q", c.name, got, c.action)
		}
	}
}
