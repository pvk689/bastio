package store

import (
	"strings"
	"testing"
)

func TestLoadMigrations(t *testing.T) {
	migrations, err := LoadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) != 12 {
		t.Fatalf("expected 12 migrations, got %d", len(migrations))
	}
	groupsMigration := migrations[11]
	if groupsMigration.Version != 12 || !strings.Contains(groupsMigration.Up, `UPDATE "groups" SET source = 'local' WHERE source = 'idp'`) {
		t.Fatalf("migration 12 must turn existing IdP groups into local groups, got %+v", groupsMigration)
	}
	if !strings.Contains(migrations[5].Up, "idx_peers_session_id") {
		t.Fatalf("migration 6 should link peers to sessions, got %+v", migrations[5])
	}
	peerMigration := migrations[6]
	if peerMigration.Version != 7 || !strings.Contains(peerMigration.Up, "idx_peers_session_gateway") {
		t.Fatalf("migration 7 should link peers to sessions per gateway, got %+v", peerMigration)
	}
	for _, want := range []string{
		"COALESCE(gateway_id,",
		"DROP INDEX IF EXISTS idx_peers_session_id",
		"DROP CONSTRAINT IF EXISTS peers_public_key_key",
	} {
		if !strings.Contains(peerMigration.Up, want) {
			t.Errorf("migration 7 up is missing %q:\n%s", want, peerMigration.Up)
		}
	}
	for _, want := range []string{
		"DROP INDEX IF EXISTS idx_peers_session_gateway",
		"idx_peers_session_id",
		"ADD CONSTRAINT peers_public_key_key UNIQUE (public_key)",
	} {
		if !strings.Contains(peerMigration.Down, want) {
			t.Errorf("migration 7 down is missing %q:\n%s", want, peerMigration.Down)
		}
	}
	peerLife := migrations[8]
	if peerLife.Version != 9 || !strings.Contains(peerLife.Up, "idx_peers_pubkey_gateway") ||
		!strings.Contains(peerLife.Up, "fw_digest") ||
		!strings.Contains(peerLife.Down, "DROP INDEX IF EXISTS idx_peers_pubkey_gateway") {
		t.Fatalf("migration 9 must make (public_key, gateway) unique, got %+v", peerLife)
	}
	queue := migrations[9]
	if queue.Version != 10 || !strings.Contains(queue.Up, "failed_at") ||
		!strings.Contains(queue.Up, "rebind_allowed_until") ||
		!strings.Contains(queue.Up, "failed_at IS NULL") ||
		!strings.Contains(queue.Down, "DROP COLUMN IF EXISTS failed_at") {
		t.Fatalf("migration 10 must add the dead-letter and rebind columns, got %+v", queue)
	}
	autoConnect := migrations[10]
	if autoConnect.Version != 11 ||
		!strings.Contains(autoConnect.Up, "auto_connect BOOLEAN NOT NULL DEFAULT false") ||
		!strings.Contains(autoConnect.Down, "DROP COLUMN IF EXISTS auto_connect") {
		t.Fatalf("migration 11 must add the admin-only auto_connect flag, got %+v", autoConnect)
	}
	last := migrations[7]
	if last.Version != 8 || !strings.Contains(last.Up, "gateways") ||
		!strings.Contains(last.Up, "destinations TEXT[] NOT NULL DEFAULT '{}'") {
		t.Fatalf("migration 8 should add gateway destinations, got %+v", last)
	}
	if !strings.Contains(last.Down, "DROP COLUMN IF EXISTS destinations") {
		t.Fatalf("migration 8 down must drop destinations: %s", last.Down)
	}
	m := migrations[0]
	if m.Version != 1 || m.Name != "init" {
		t.Fatalf("unexpected migration identity %+v", m)
	}
	if !strings.Contains(m.Up, "CREATE TABLE users") {
		t.Fatal("up migration should create users")
	}
	if !strings.Contains(m.Down, "DROP TABLE IF EXISTS users") {
		t.Fatal("down migration should drop users")
	}
	if !strings.Contains(m.Up, `CREATE TABLE "groups"`) {
		t.Fatal("groups table must be quoted (PostgreSQL keyword)")
	}
}
