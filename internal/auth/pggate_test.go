package auth

import (
	"os"
	"testing"
)

// pgGate: see internal/store/pggate_test.go. CI sets BASTIO_TEST_PG_REQUIRED=1 so
// a missing BASTIO_TEST_PG_URL fails instead of silently skipping.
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
	if _, a, _ := pgGate(env(map[string]string{})); a != "skip" {
		t.Errorf("unset: %s", a)
	}
	if _, a, _ := pgGate(env(map[string]string{"BASTIO_TEST_PG_REQUIRED": "1"})); a != "fail" {
		t.Errorf("required: %s", a)
	}
	if _, a, _ := pgGate(env(map[string]string{"BASTIO_TEST_PG_REQUIRED": "0"})); a != "skip" {
		t.Errorf("required=0: %s", a)
	}
	if _, a, _ := pgGate(env(map[string]string{"BASTIO_TEST_PG_URL": "x", "BASTIO_TEST_PG_REQUIRED": "1"})); a != "run" {
		t.Errorf("url: %s", a)
	}
}
