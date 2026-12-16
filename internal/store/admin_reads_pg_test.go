package store

import (
	"context"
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
