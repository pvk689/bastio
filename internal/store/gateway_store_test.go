package store

import (
	"strings"
	"testing"
)

func TestGatewayAckIsScoped(t *testing.T) {
	if !strings.Contains(ackSQL, "gateway_id = $2::uuid") {
		t.Fatalf("ack SQL must scope IDs to the authenticated gateway:\n%s", ackSQL)
	}
	if strings.Count(ackSQL, "gateway_id") < 1 {
		t.Fatal("ack SQL has no gateway_id filter")
	}
}

func TestGatewayStatusIsStickyOffline(t *testing.T) {
	for _, sql := range []string{heartbeatSQL, registerSQL, bootstrapRebindSQL} {
		if !strings.Contains(sql, "WHEN status = 'offline'") && !strings.Contains(sql, "WHEN gateways.status = 'offline'") {
			t.Errorf("SQL must preserve an admin offline status:\n%s", sql)
		}
		if strings.Contains(sql, "status = 'online' WHERE") {
			t.Errorf("SQL unconditionally sets online:\n%s", sql)
		}
	}
}

func TestGatewayRegisterPreservesIdentity(t *testing.T) {
	// Re-registration with the same identity token must not rewrite identity
	// fields; only local interface/liveness fields may change. Declared
	// destinations are identity too: a stale agent must not silently change
	// which networks its existing peers may reach.
	for _, field := range []string{"name", "region", "endpoint", "public_key", "subnet", "destinations"} {
		if strings.Contains(registerSQL, field+" = EXCLUDED."+field) {
			t.Errorf("register SQL overwrites %s on re-registration:\n%s", field, registerSQL)
		}
	}
	if !strings.Contains(registerSQL, "destinations") || !strings.Contains(gatewayColumns, "destinations") {
		t.Fatalf("register must read and store declared destinations:\n%s\n%s", registerSQL, gatewayColumns)
	}
	if !strings.Contains(registerSQL, "ON CONFLICT (token_hash) DO UPDATE") {
		t.Fatalf("register must upsert by token hash:\n%s", registerSQL)
	}
}

func TestGatewayBootstrapRebindUpdatesDestinations(t *testing.T) {
	// A bootstrap rebind is a fresh registration after token loss: the
	// declared CIDRs must follow the agent, while identity fields stay put.
	if !strings.Contains(bootstrapRebindSQL, "destinations = $4") {
		t.Fatalf("bootstrap rebind must persist destinations:\n%s", bootstrapRebindSQL)
	}
	setClause := bootstrapRebindSQL[strings.Index(bootstrapRebindSQL, "SET ")+4:]
	setClause = setClause[:strings.Index(setClause, "WHERE")]
	for _, field := range []string{"name =", "region =", "endpoint =", "public_key =", "subnet ="} {
		if strings.Contains(setClause, field) {
			t.Errorf("bootstrap rebind must not overwrite %s:\n%s", field, bootstrapRebindSQL)
		}
	}
	if !strings.Contains(`SELECT `+gatewayColumns, "destinations") {
		t.Fatal("gateway reads (including List) must include destinations")
	}
}

func TestGatewayPurgeKeepsUndeliveredCommands(t *testing.T) {
	if !strings.Contains(purgeCommandsSQL, "delivered_at IS NOT NULL") {
		t.Fatalf("purge must not delete undelivered commands:\n%s", purgeCommandsSQL)
	}
	if !strings.Contains(purgeCommandsSQL, "delivered_at < now()") {
		t.Fatalf("purge must use a retention window:\n%s", purgeCommandsSQL)
	}
}

func TestGatewayDeleteGuardsPeers(t *testing.T) {
	// The guard is implemented in Go around the count query so the error can
	// be mapped to HTTP 409. Keep the query in one place for review.
	if !strings.Contains(gatewayPeerCountSQL, "count(*) FROM peers WHERE gateway_id") {
		t.Fatal("delete guard must count peers by gateway_id")
	}
}

func TestGatewayCommandsExcludeDeadLetters(t *testing.T) {
	// A dead-lettered command must leave the poll window; otherwise 100 poison
	// commands wedge the queue for good.
	if !strings.Contains(commandsSQL, "failed_at IS NULL") || !strings.Contains(commandsSQL, "delivered_at IS NULL") {
		t.Fatalf("commands SQL must skip delivered and dead-lettered commands:\n%s", commandsSQL)
	}
	if !strings.Contains(nackSQL, "gateway_id = $2::uuid") {
		t.Fatalf("nack must be scoped to the authenticated gateway:\n%s", nackSQL)
	}
}

func TestBootstrapRebindRequiresArmOrStale(t *testing.T) {
	for _, want := range []string{"rebind_allowed_until > now()", "last_seen < now()", "public_key"} {
		if !strings.Contains(rebindLookupSQL, want) {
			t.Errorf("rebind lookup must read %q:\n%s", want, rebindLookupSQL)
		}
	}
	if !strings.Contains(bootstrapRebindSQL, "rebind_allowed_until = NULL") {
		t.Fatalf("a used rebind permission must be cleared:\n%s", bootstrapRebindSQL)
	}
}
