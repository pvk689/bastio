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

func TestUserEmailSQLScopesByID(t *testing.T) {
	// Admin rights are decided by the email allowlist, so the lookup must be a
	// direct, indexed read of the user's current email.
	for _, want := range []string{"SELECT email FROM users", "WHERE id = $1::uuid"} {
		if !strings.Contains(userEmailSQL, want) {
			t.Errorf("userEmailSQL missing %q:\n%s", want, userEmailSQL)
		}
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

func TestAuditQuerySQLSupportsFiltersAndPagination(t *testing.T) {
	for _, want := range []string{
		"LEFT JOIN (SELECT id AS user_id, email, display_name FROM users)",
		"($1 = '' OR action = $1)",
		"strpos(lower(COALESCE(u.email,'')), lower($2)) > 0",
		"strpos(lower(COALESCE(u.display_name,'')), lower($2)) > 0",
		"strpos(lower(target), lower($3)) > 0",
		"metadata->>'outcome' = $4",
		"created_at >= $5",
		"created_at <= $6",
		"id < $7",
		"ORDER BY id DESC LIMIT $8",
	} {
		if !strings.Contains(auditQuerySQL, want) {
			t.Errorf("auditQuerySQL missing %q:\n%s", want, auditQuerySQL)
		}
	}
}

func TestSessionSelectIncludesUserAndPeerDetails(t *testing.T) {
	for _, want := range []string{
		"COALESCE(u.display_name,'')",
		"u.status::text",
		"s.revoked_at",
		"FROM peers pp LEFT JOIN gateways g ON g.id = pp.gateway_id",
		"pp.session_id = s.id",
		"GatewayName",
		"GatewayStatus",
	} {
		if !strings.Contains(sessionSelect, want) {
			t.Errorf("sessionSelect missing %q:\n%s", want, sessionSelect)
		}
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

// UpsertUser must only refresh the profile: groups are admin-assigned now and
// device posture is no longer populated, so an SSO login must not delete
// memberships or overwrite a legacy posture value. The check reads the SQL in
// internal/auth/pgstore.go because that package has no DB-less seam.
func TestUpsertUserOnlyRefreshesTheProfile(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "auth", "pgstore.go"))
	if err != nil {
		t.Fatalf("read auth/pgstore.go: %v", err)
	}
	text := string(src)
	start := strings.Index(text, "func (p *pgStore) UpsertUser")
	if start < 0 {
		t.Fatal("UpsertUser not found")
	}
	body := text[start:]
	if next := strings.Index(body[1:], "\nfunc "); next >= 0 {
		body = body[:next+1]
	}
	flat := strings.Join(strings.Fields(body), " ")
	for _, forbidden := range []string{"user_groups", "DELETE FROM", "device_posture"} {
		if strings.Contains(flat, forbidden) {
			t.Fatalf("UpsertUser must not touch %q:\n%s", forbidden, flat)
		}
	}
	for _, want := range []string{
		"INSERT INTO users (external_subject, email, display_name, last_login_at)",
		"ON CONFLICT (external_subject) DO UPDATE",
		"last_login_at = now()",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("UpsertUser is missing %q", want)
		}
	}
}
