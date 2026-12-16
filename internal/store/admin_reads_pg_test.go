package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSessionsAndAuditQueries(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := NewPolicyStore(pool)

	var userID, gatewayID, sessionID, peer1, peer2 string
	if err := pool.QueryRow(ctx, `
		INSERT INTO users (external_subject, email, display_name, status)
		VALUES ('sub-1', 'alice@example.com', 'Alice Example', 'active')
		RETURNING id::text`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO gateways (name, region, endpoint, public_key, subnet, interface, token_hash, status, last_seen)
		VALUES ('dev-gw', 'eu', 'dev.example.com:51820', 'gwpub', '10.43.0.0/24', 'wg0', 'tokhash', 'online', now())
		RETURNING id::text`).Scan(&gatewayID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO sessions (user_id, token_hash, expires_at, policy_version, revoked_at)
		VALUES ($1::uuid, 'hash-1', now() + interval '8 hours', 7, now() - interval '5 minutes')
		RETURNING id::text`, userID).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO peers (public_key, assigned_ip, session_id, created_at)
		VALUES ('pubkey-1', '10.42.0.2'::inet, $1::uuid, now() - interval '2 minutes')
		RETURNING id::text`, sessionID).Scan(&peer1); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO peers (public_key, assigned_ip, session_id, gateway_id, created_at)
		VALUES ('pubkey-1', '10.43.0.2'::inet, $1::uuid, $2::uuid, now() - interval '1 minute')
		RETURNING id::text`, sessionID, gatewayID).Scan(&peer2); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET peer_id = $1::uuid WHERE id = $2::uuid`, peer1, sessionID); err != nil {
		t.Fatal(err)
	}

	sessions, err := ps.Sessions(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	s := sessions[0]
	if s.ID != sessionID || s.UserEmail != "alice@example.com" || s.UserDisplayName != "Alice Example" ||
		s.UserStatus != "active" || !s.Revoked || s.RevokedAt == nil || s.PeerIP != "10.42.0.2/32" ||
		s.PolicyVersion != 7 {
		t.Fatalf("session row = %+v", s)
	}
	if len(s.Peers) != 2 {
		t.Fatalf("session peers = %+v", s.Peers)
	}
	if s.Peers[0].ID != peer1 || s.Peers[0].AssignedIP != "10.42.0.2/32" ||
		s.Peers[0].AssignedIPv6 != "fd00:7670:6e00::a2a:2" || s.Peers[0].GatewayName != "" {
		t.Fatalf("embedded peer = %+v", s.Peers[0])
	}
	if s.Peers[1].ID != peer2 || s.Peers[1].AssignedIP != "10.43.0.2/32" ||
		s.Peers[1].AssignedIPv6 != "fd00:7670:6e00::a2b:2" || s.Peers[1].GatewayID != gatewayID ||
		s.Peers[1].GatewayName != "dev-gw" || s.Peers[1].GatewayRegion != "eu" ||
		s.Peers[1].GatewayStatus != "online" {
		t.Fatalf("remote peer = %+v", s.Peers[1])
	}

	// Audit events: admin changes, a session lifecycle event, a legacy/system
	// event with no actor, and an event whose actor user row was deleted (there
	// is no FK on audit_events.actor_id, so the join must yield empty email/name
	// while still returning the stored actor id).
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events (actor_id, action, target, metadata, created_at)
		VALUES ($1::uuid, 'rule.update', 'rule-1', '{"name":"office","via":"admin_jwt"}'::jsonb, now() - interval '2 hours'),
		       ($1::uuid, 'rule.delete', 'rule-2', '{"via":"admin_jwt","outcome":"failure"}'::jsonb, now() - interval '1 hour'),
		       ($1::uuid, 'session.create', $2, '{"profiles":2}'::jsonb, now() - interval '30 minutes'),
		       (NULL, 'system.cleanup', '', '{}'::jsonb, now() - interval '50 minutes'),
		       ('00000000-0000-4000-8000-00000000dead'::uuid, 'user.status', 'deleted-user', '{"status":"active"}'::jsonb, now() - interval '55 minutes')`,
		userID, sessionID); err != nil {
		t.Fatal(err)
	}

	all, err := ps.Audit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 || all[0].Action != "user.status" || all[len(all)-1].Action != "rule.update" {
		t.Fatalf("audit all (newest id first) = %+v", all)
	}
	byActionMap := map[string]AuditRow{}
	for _, row := range all {
		byActionMap[row.Action] = row
	}
	if created := byActionMap["session.create"]; created.ActorEmail != "alice@example.com" ||
		created.ActorName != "Alice Example" || created.Target != sessionID {
		t.Fatalf("session.create audit row = %+v", created)
	}
	if sys := byActionMap["system.cleanup"]; sys.Actor != "" || sys.ActorEmail != "" || sys.ActorName != "" {
		t.Fatalf("system event actor = %+v, want empty", sys)
	}
	if deleted := byActionMap["user.status"]; deleted.Actor != "00000000-0000-4000-8000-00000000dead" ||
		deleted.ActorEmail != "" || deleted.ActorName != "" {
		t.Fatalf("deleted actor event = %+v, want stored id and empty joined profile", deleted)
	}
	byAction, err := ps.AuditByAction(ctx, "rule.update", 50)
	if err != nil || len(byAction) != 1 || byAction[0].Target != "rule-1" || byAction[0].ActorEmail != "alice@example.com" {
		t.Fatalf("audit by action = %+v err=%v", byAction, err)
	}
	byOutcome, err := ps.AuditQuery(ctx, AuditFilter{Outcome: "failure", Limit: 50})
	if err != nil || len(byOutcome) != 1 || byOutcome[0].Action != "rule.delete" {
		t.Fatalf("audit outcome filter = %+v err=%v", byOutcome, err)
	}
	filtered, err := ps.AuditQuery(ctx, AuditFilter{
		Action: "rule.delete", Actor: "ALICE@", Target: "rule-2",
		From: time.Now().Add(-3 * time.Hour), To: time.Now(),
		Limit: 10,
	})
	if err != nil || len(filtered) != 1 || filtered[0].Action != "rule.delete" {
		t.Fatalf("audit filtered = %+v err=%v", filtered, err)
	}
	filtered, err = ps.AuditQuery(ctx, AuditFilter{Outcome: "failure", Limit: 10})
	if err != nil || len(filtered) != 1 || filtered[0].Action != "rule.delete" {
		t.Fatalf("audit outcome filter = %+v err=%v", filtered, err)
	}
	if none, err := ps.AuditQuery(ctx, AuditFilter{Actor: "nobody@example.com", Limit: 10}); err != nil || len(none) != 0 {
		t.Fatalf("audit unknown actor = %+v err=%v", none, err)
	}
	// Keyset pagination: after the first page (limit 1), before=that id returns the older rows.
	page1, err := ps.AuditQuery(ctx, AuditFilter{Limit: 1})
	if err != nil || len(page1) != 1 {
		t.Fatalf("audit page1 = %+v err=%v", page1, err)
	}
	page2, err := ps.AuditQuery(ctx, AuditFilter{Before: page1[0].ID, Limit: 1})
	if err != nil || len(page2) != 1 || page2[0].ID >= page1[0].ID {
		t.Fatalf("audit page2 = %+v err=%v", page2, err)
	}
}

func TestDashboardCountsPGIncludesExpiredDisabledAndPeerRows(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := NewPolicyStore(pool)
	var activeUser, disabledUser, activeSession, expiredSession, gatewayID string
	if err := pool.QueryRow(ctx, `INSERT INTO users (email) VALUES ('active@example.com') RETURNING id::text`).Scan(&activeUser); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, status) VALUES ('disabled@example.com', 'disabled') RETURNING id::text`).Scan(&disabledUser); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1::uuid, 'active', now() + interval '1 hour') RETURNING id::text`, activeUser).Scan(&activeSession); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1::uuid, 'expired', now() - interval '1 hour') RETURNING id::text`, disabledUser).Scan(&expiredSession); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO gateways (name, region, endpoint, public_key, subnet, interface, token_hash) VALUES ('dashboard-gw', 'test', 'localhost:51820', 'gwkey', '10.43.0.0/24', 'wg0', 'dashboard-token') RETURNING id::text`).Scan(&gatewayID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO peers (public_key, assigned_ip, session_id, gateway_id) VALUES ('key-a', '10.42.0.2'::inet, $1::uuid, NULL), ('key-b', '10.43.0.2'::inet, $1::uuid, $3::uuid), ('key-c', '10.42.0.4'::inet, $2::uuid, NULL)`, activeSession, expiredSession, gatewayID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO rules (name, priority, effect, enabled) VALUES ('enabled', 1, 'allow', true), ('disabled', 2, 'deny', false)`); err != nil {
		t.Fatal(err)
	}
	got, err := ps.DashboardCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := DashboardCounts{UsersTotal: 2, UsersActive: 1, UsersDisabled: 1, SessionsActive: 1, PeersActive: 2, RulesEnabled: 1}
	if got != want {
		t.Fatalf("DashboardCounts = %+v, want %+v", got, want)
	}
}

func TestSessionsPagePGKeysetFiltersAndProfiles(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := NewPolicyStore(pool)
	var userID, searchUserID, gwA, gwB string
	if err := pool.QueryRow(ctx, `INSERT INTO users(email) VALUES ('history@example.com') RETURNING id::text`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name, key string
		out       *string
	}{{"page-gw-a", "pg-a", &gwA}, {"page-gw-b", "pg-b", &gwB}} {
		if err := pool.QueryRow(ctx, `INSERT INTO gateways(name,region,endpoint,public_key,subnet,interface,token_hash) VALUES ($1,'test','localhost:51820',$2,'10.43.0.0/24','wg0',$2) RETURNING id::text`, item.name, item.key).Scan(item.out); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE gateways SET name='old-gateway-search' WHERE id=$1::uuid`, gwA); err != nil {
		t.Fatal(err)
	}
	const count = 530
	if err := pool.QueryRow(ctx, `INSERT INTO users(email) VALUES ('old-search-target@example.com') RETURNING id::text`).Scan(&searchUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO "groups"(name,source) VALUES ('history-search-group','local')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_groups(user_id,group_id) SELECT $1::uuid,id FROM "groups" WHERE name='history-search-group'`, searchUserID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		var sid string
		issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i/2) * time.Second)
		uID := userID
		if i == count-1 {
			uID = searchUserID
		}
		if err := pool.QueryRow(ctx, `INSERT INTO sessions(user_id,token_hash,expires_at,issued_at) VALUES($1::uuid,$2,now()+interval '1 hour',$3) RETURNING id::text`, uID, fmt.Sprintf("page-token-%d", i), issued).Scan(&sid); err != nil {
			t.Fatal(err)
		}
		if i == count-1 {
			if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1::uuid`, sid); err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			for j, gid := range []string{gwA, gwB} {
				ip := fmt.Sprintf("10.42.0.%d", j+2)
				key := fmt.Sprintf("multi-key-%d", j)
				if _, err := pool.Exec(ctx, `INSERT INTO peers(public_key,assigned_ip,session_id,gateway_id) VALUES($1,$2::inet,$3::uuid,$4::uuid)`, key, ip, sid, gid); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	seen := map[string]bool{}
	var before time.Time
	beforeID := ""
	pages := 0
	for {
		page, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 100, BeforeIssuedAt: before, BeforeID: beforeID})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page.Items {
			if seen[row.ID] {
				t.Fatalf("duplicate session %s", row.ID)
			}
			seen[row.ID] = true
		}
		pages++
		if !page.HasMore {
			break
		}
		before, beforeID = page.NextIssuedAt, page.NextID
	}
	if len(seen) != count || pages < 6 {
		t.Fatalf("seen=%d pages=%d", len(seen), pages)
	}
	filteredCounts, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, State: "active"})
	if err != nil || filteredCounts.Filtered != count-1 || filteredCounts.FilteredActive != count-1 || filteredCounts.FilteredRevoked != 0 {
		t.Fatalf("active-state filter=%d err=%v", filteredCounts.Filtered, err)
	}
	revokedCounts, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, State: "revoked"})
	if err != nil || revokedCounts.Filtered != 1 || revokedCounts.FilteredRevoked != 1 {
		t.Fatalf("revoked-state counts=%+v err=%v", revokedCounts, err)
	}
	embedded, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Embedded: true})
	if err != nil || embedded.Filtered != 0 {
		t.Fatalf("embedded filter=%d err=%v", embedded.Filtered, err)
	}
	if _, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, State: "invalid"}); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("invalid state err=%v", err)
	}
	if _, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, GatewayID: "invalid"}); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("invalid gateway err=%v", err)
	}
	search, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "old-search-target"})
	if err != nil || search.Filtered != 1 || len(search.Items) != 1 || !search.Items[0].Revoked || search.FilteredRevoked != 1 {
		t.Fatalf("search filtered=%d err=%v", search.Filtered, err)
	}
	if _, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: strings.Repeat("x", 201)}); err == nil {
		t.Fatal("accepted overlong search")
	}
	if _, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: string([]byte{0xff})}); err == nil {
		t.Fatal("accepted invalid UTF-8 search")
	}
	groupSearch, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "history-search-group"})
	if err != nil || groupSearch.Filtered != 1 {
		t.Fatalf("group search filtered=%d err=%v", groupSearch.Filtered, err)
	}
	oldGatewaySearch, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "old-gateway-search", BeforeIssuedAt: time.Date(2026, 12, 1, 0, 4, 0, 0, time.UTC), BeforeID: "ffffffff-ffff-ffff-ffff-ffffffffffff"})
	if err != nil || oldGatewaySearch.Filtered != 1 || len(oldGatewaySearch.Items) != 1 || len(oldGatewaySearch.Items[0].Peers) != 2 {
		t.Fatalf("old multi-gateway search page=%+v err=%v", oldGatewaySearch, err)
	}
	for _, query := range []string{"old-gateway-search", "multi-key-0", "10.42.0.2", "fd00:7670:6e00::a2a:2", "fd00:7670:6e00:0:0:0:a2a:2", "fd00:7670:6e00::a2a:3"} {
		result, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: query})
		if err != nil || result.Filtered != 1 {
			t.Errorf("search %q filtered=%d err=%v", query, result.Filtered, err)
		}
		if strings.HasPrefix(query, "fd00:") && (len(result.Items) != 1 || result.Items[0].IssuedAt.After(time.Date(2026, 12, 1, 0, 5, 0, 0, time.UTC))) {
			t.Errorf("historical IPv6 search %q returned unexpected page", query)
		}
	}
	oldIPv6Page, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "fd00:7670:6e00::a2a:2", BeforeIssuedAt: time.Date(2026, 12, 1, 0, 4, 0, 0, time.UTC), BeforeID: "ffffffff-ffff-ffff-ffff-ffffffffffff"})
	if err != nil || oldIPv6Page.Filtered != 1 || len(oldIPv6Page.Items) != 1 || oldIPv6Page.Items[0].IssuedAt.After(time.Date(2026, 12, 1, 0, 2, 0, 0, time.UTC)) {
		t.Fatalf("historical IPv6 keyset search page=%+v err=%v", oldIPv6Page, err)
	}
	wrongPrefix, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "fd00:7670:6e01::a2a:2"})
	if err != nil || wrongPrefix.Filtered != 0 {
		t.Fatalf("wrong IPv6 prefix matched %d sessions, err=%v", wrongPrefix.Filtered, err)
	}
	wrongPrefixCompressed, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "fd00:7670:6e01:0:0:0:a2a:2"})
	if err != nil || wrongPrefixCompressed.Filtered != 0 {
		t.Fatalf("expanded wrong IPv6 prefix matched %d, err=%v", wrongPrefixCompressed.Filtered, err)
	}
	wrongAddress, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "fd00:7670:6e00::a2a:3"})
	if err != nil || wrongAddress.Filtered != 1 {
		t.Fatalf("other valid derived IPv6 expected one matching peer/session, got %d err=%v", wrongAddress.Filtered, err)
	}
	matchingActive, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, Search: "old-search-target", State: "active"})
	if err != nil || matchingActive.Filtered != 0 || matchingActive.FilteredRevoked != 0 {
		t.Fatalf("search+state filtered=%d err=%v", matchingActive.Filtered, err)
	}
	filtered, err := ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, GatewayID: gwA})
	if err != nil || filtered.Filtered != 1 || len(filtered.Items) != 1 || len(filtered.Items[0].Peers) != 2 {
		t.Fatalf("gateway filtered=%d items=%d err=%v", filtered.Filtered, len(filtered.Items), err)
	}
	embedded, err = ps.SessionsPage(ctx, SessionPageFilter{Limit: 10, GatewayID: gwA, Embedded: true})
	if err != nil || embedded.Filtered != 0 {
		t.Fatalf("intersecting gateway filters filtered=%d err=%v", embedded.Filtered, err)
	}
	for _, tc := range []SessionPageFilter{{Limit: 10, BeforeIssuedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, {Limit: 10, BeforeID: "11111111-1111-1111-1111-111111111111"}} {
		if _, err := ps.SessionsPage(ctx, tc); err == nil {
			t.Errorf("accepted partial cursor %+v", tc)
		}
	}
}

func TestAuditQueryInclusiveDateBoundary(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := NewPolicyStore(pool)
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events (action, target, created_at)
		VALUES ('boundary.start', 'in-start', '2026-12-15T00:00:00Z'::timestamptz),
		       ('boundary.end', 'in-end', '2026-12-15T23:59:59.999999Z'::timestamptz),
		       ('boundary.next', 'out-next', '2026-12-16T00:00:00Z'::timestamptz)`); err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	to := from.Add(24*time.Hour - time.Nanosecond) // same inclusive UTC day end the API uses
	rows, err := ps.AuditQuery(ctx, AuditFilter{From: from, To: to, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Action != "boundary.end" || rows[1].Action != "boundary.start" {
		t.Fatalf("date-only boundaries = %+v, want start and end inclusive, next day excluded", rows)
	}
	// An exact RFC3339 upper bound still excludes later events on the same day.
	noon := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	rows, err = ps.AuditQuery(ctx, AuditFilter{From: from, To: noon, Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Action != "boundary.start" {
		t.Fatalf("exact RFC3339 upper bound = %+v err=%v", rows, err)
	}
}
