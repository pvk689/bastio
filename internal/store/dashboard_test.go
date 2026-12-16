package store

import (
	"strings"
	"testing"
)

func TestDashboardCountsSQLIsUnboundedAndCountsPeersSeparately(t *testing.T) {
	for _, want := range []string{
		"FROM users", "status = 'active'", "status = 'disabled'",
		"FROM sessions WHERE revoked_at IS NULL AND expires_at > now()",
		"FROM peers p JOIN sessions s ON s.id = p.session_id",
		"FROM rules WHERE enabled",
	} {
		if !strings.Contains(dashboardCountsSQL, want) {
			t.Errorf("dashboard query missing %q", want)
		}
	}
	if strings.Contains(strings.ToLower(dashboardCountsSQL), "limit") {
		t.Fatal("dashboard aggregates must not be truncated")
	}
}
