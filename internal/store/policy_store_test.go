package store

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// ruleRow is a stand-in for a pgx row selected with ruleColumns, so scanRule
// can be exercised without a database.
type ruleRow struct {
	id, name, effect, dns          string
	priority                       int
	fullTunnel, enabled            bool
	subjects, dests, ports         []byte
	protocols, timeWindow, posture []byte
}

func (r ruleRow) Scan(dest ...any) error {
	*dest[0].(*string) = r.id
	*dest[1].(*string) = r.name
	*dest[2].(*int) = r.priority
	*dest[3].(*string) = r.effect
	*dest[4].(*[]byte) = r.subjects
	*dest[5].(*[]byte) = r.dests
	*dest[6].(*[]byte) = r.ports
	*dest[7].(*[]byte) = r.protocols
	*dest[8].(*[]byte) = r.timeWindow
	*dest[9].(*[]byte) = r.posture
	*dest[10].(*string) = r.dns
	*dest[11].(*bool) = r.fullTunnel
	*dest[12].(*bool) = r.enabled
	return nil
}

func TestScanRuleDecodesAllColumns(t *testing.T) {
	row := ruleRow{
		id:        "11111111-1111-1111-1111-111111111111",
		name:      "office",
		priority:  10,
		effect:    "allow",
		subjects:  []byte(`{"users":["u1"],"groups":["g1"]}`),
		dests:     []byte(`["10.0.0.0/8"]`),
		ports:     []byte(`[443]`),
		protocols: []byte(`["tcp"]`),
		timeWindow: []byte(
			`{"start":"09:00","end":"17:00","days":["mon"]}`),
		posture:    []byte(`{"managed":"true"}`),
		dns:        "10.0.0.53",
		fullTunnel: true,
		enabled:    false,
	}
	got, err := scanRule(row)
	if err != nil {
		t.Fatalf("scanRule: %v", err)
	}
	if got.ID != row.id || got.Name != "office" || got.Priority != 10 || got.Effect != "allow" {
		t.Fatalf("scalar columns decoded wrong: %+v", got)
	}
	if !reflect.DeepEqual(got.Subjects.Users, []string{"u1"}) ||
		!reflect.DeepEqual(got.Subjects.Groups, []string{"g1"}) {
		t.Fatalf("subjects decoded wrong: %+v", got.Subjects)
	}
	if !reflect.DeepEqual(got.Destinations, []string{"10.0.0.0/8"}) {
		t.Fatalf("destinations decoded wrong: %+v", got.Destinations)
	}
	if !reflect.DeepEqual(got.Ports, []int{443}) {
		t.Fatalf("ports decoded wrong: %+v", got.Ports)
	}
	if !reflect.DeepEqual(got.Protocols, []string{"tcp"}) {
		t.Fatalf("protocols decoded wrong: %+v", got.Protocols)
	}
	if got.TimeWindow == nil || got.TimeWindow.Start != "09:00" ||
		got.TimeWindow.End != "17:00" || !reflect.DeepEqual(got.TimeWindow.Days, []string{"mon"}) {
		t.Fatalf("time window decoded wrong: %+v", got.TimeWindow)
	}
	if !reflect.DeepEqual(got.DevicePosture, map[string]string{"managed": "true"}) {
		t.Fatalf("posture decoded wrong: %+v", got.DevicePosture)
	}
	if got.DNS != "10.0.0.53" || !got.FullTunnel || got.Enabled {
		t.Fatalf("dns/full_tunnel/enabled decoded wrong: %+v", got)
	}
}

func TestScanRuleEmptyOptionalColumns(t *testing.T) {
	// The schema defaults time_window_json/device_posture_json to '{}'; GetRule
	// must decode that the same way ListRules does (no pointer, empty map).
	row := ruleRow{
		id: "11111111-1111-1111-1111-111111111111", name: "n", priority: 1, effect: "deny",
		subjects: []byte(`{"users":[],"groups":[]}`), dests: []byte(`[]`),
		ports: []byte(`[]`), protocols: []byte(`[]`),
		timeWindow: []byte(`{}`), posture: []byte(`{}`), enabled: true,
	}
	got, err := scanRule(row)
	if err != nil {
		t.Fatalf("scanRule: %v", err)
	}
	if got.TimeWindow != nil {
		t.Fatalf("empty time window should decode to nil, got %+v", got.TimeWindow)
	}
	if got.DevicePosture == nil || len(got.DevicePosture) != 0 {
		t.Fatalf("empty posture should decode to empty map, got %+v", got.DevicePosture)
	}
}

func TestRuleColumnsMatchScanOrder(t *testing.T) {
	// scanRule scans 13 destinations; ruleColumns must list 13 columns so a
	// column added to one without the other fails here instead of at runtime.
	if n := strings.Count(ruleColumns, ",") + 1; n != 13 {
		t.Fatalf("ruleColumns has %d columns, scanRule scans 13:\n%s", n, ruleColumns)
	}
	for _, col := range []string{"id::text", "time_window_json", "device_posture_json", "full_tunnel"} {
		if !strings.Contains(ruleColumns, col) {
			t.Errorf("ruleColumns is missing %q:\n%s", col, ruleColumns)
		}
	}
}

func TestUpdateRuleSQLCoversAllMutableColumns(t *testing.T) {
	for _, col := range []string{
		"name", "priority", "effect", "subjects_json", "destinations_json",
		"ports_json", "protocols_json", "time_window_json", "device_posture_json",
		"dns", "full_tunnel", "enabled",
	} {
		if !strings.Contains(updateRuleSQL, col+" = $") {
			t.Errorf("updateRuleSQL does not set %s:\n%s", col, updateRuleSQL)
		}
	}
	if !strings.Contains(updateRuleSQL, "updated_at = now()") {
		t.Fatalf("updateRuleSQL must bump updated_at:\n%s", updateRuleSQL)
	}
	if strings.Contains(updateRuleSQL, "created_at") {
		t.Fatalf("updateRuleSQL must not touch created_at:\n%s", updateRuleSQL)
	}
}

func TestGroupMembersSQLJoinsUsersOrderedByEmail(t *testing.T) {
	for _, want := range []string{"JOIN users u ON u.id = ug.user_id", "WHERE ug.group_id = $1::uuid", "ORDER BY u.email"} {
		if !strings.Contains(groupMembersSQL, want) {
			t.Errorf("groupMembersSQL missing %q:\n%s", want, groupMembersSQL)
		}
	}
}

func TestUserHasIdPGroupSQLScopesUserGroupAndSource(t *testing.T) {
	for _, want := range []string{
		`JOIN "groups" g ON g.id = ug.group_id`,
		"ug.user_id = $1::uuid",
		"g.name = $2",
		"g.source = 'idp'",
		"SELECT EXISTS",
	} {
		if !strings.Contains(userHasIdPGroupSQL, want) {
			t.Errorf("userHasIdPGroupSQL missing %q:\n%s", want, userHasIdPGroupSQL)
		}
	}
	if strings.Contains(userHasIdPGroupSQL, "$1 = ug.user_id") {
		t.Fatalf("UUID cast must stay on the parameter side:\n%s", userHasIdPGroupSQL)
	}
}

func TestSessionsByUserSQLScopesAndOrders(t *testing.T) {
	if !strings.Contains(sessionsByUserSQL, "WHERE s.user_id = $1::uuid") {
		t.Fatalf("sessionsByUserSQL must filter by user:\n%s", sessionsByUserSQL)
	}
	if !strings.Contains(sessionsByUserSQL, "ORDER BY s.issued_at DESC") {
		t.Fatalf("sessionsByUserSQL must be newest first:\n%s", sessionsByUserSQL)
	}
}

func TestAuditByActionSQLFiltersAction(t *testing.T) {
	if !strings.Contains(auditByActionSQL, "WHERE action = $1") {
		t.Fatalf("auditByActionSQL must filter by action:\n%s", auditByActionSQL)
	}
	if !strings.Contains(auditByActionSQL, "ORDER BY id DESC") {
		t.Fatalf("auditByActionSQL must be newest first:\n%s", auditByActionSQL)
	}
}

func TestValidGroupSource(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "local", false},
		{"local", "local", false},
		{"idp", "idp", false},
		{"sso", "", true},
		{"LOCAL", "", true},
	}
	for _, tc := range cases {
		got, err := validGroupSource(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("validGroupSource(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("validGroupSource(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

// TestUpsertUserOnlyClearsIdPMemberships guards the auth invariant: an SSO
// login replaces IdP group memberships but must keep admin-assigned local
// groups. The check reads the SQL in internal/auth/pgstore.go because that
// package has no DB-less seam; the store package owns this regression test.
func TestUpsertUserOnlyClearsIdPMemberships(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "auth", "pgstore.go"))
	if err != nil {
		t.Fatalf("read auth/pgstore.go: %v", err)
	}
	flat := strings.Join(strings.Fields(string(src)), " ")

	const del = "DELETE FROM user_groups WHERE user_id = $1"
	if n := strings.Count(flat, del); n != 1 {
		t.Fatalf("expected exactly one user_groups delete in UpsertUser, found %d", n)
	}
	const want = del + ` AND group_id IN (SELECT id FROM "groups" WHERE source = 'idp')`
	if !strings.Contains(flat, want) {
		t.Fatalf("UpsertUser must only delete IdP memberships; want SQL:\n%s", want)
	}
}
