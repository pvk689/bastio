package auth

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/store"
)

// pgTestPool is a scratch database on the server in BASTIO_TEST_PG_URL (skipped
// when unset, so `go test ./...` stays hermetic).
func pgTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := pgBaseURL(t)
	ctx := context.Background()
	admin, err := store.NewPostgres(ctx, base, 2)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := fmt.Sprintf("bastio_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		admin.Close()
		t.Fatalf("create database: %v", err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + name
	pool, err := store.NewPostgres(ctx, u.String(), 4)
	if err != nil {
		t.Fatalf("connect scratch db: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close()
	})
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

// an IdP claiming a group name that an admin created locally must not turn
// it into an IdP group (which wiped its members on the next login, made it
// read-only and, named like the admin group, granted admin without the IdP).
func TestUpsertUserDoesNotConvertLocalGroup(t *testing.T) {
	pool := pgTestPool(t)
	ctx := context.Background()
	ps := &pgStore{db: pool}

	bob, err := ps.UpsertUser(ctx, "bob-sub", "bob@example.com", "Bob", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var localID, adminLocalID string
	if err := pool.QueryRow(ctx, `INSERT INTO "groups" (name, source) VALUES ('ops','local') RETURNING id::text`).Scan(&localID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO "groups" (name, source) VALUES ('bastio-admins','local') RETURNING id::text`).Scan(&adminLocalID); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{localID, adminLocalID} {
		if _, err := pool.Exec(ctx, `INSERT INTO user_groups (user_id, group_id) VALUES ($1::uuid,$2::uuid)`, bob, g); err != nil {
			t.Fatal(err)
		}
	}

	// bob logs in again and his IdP now claims both names.
	if _, err := ps.UpsertUser(ctx, "bob-sub", "bob@example.com", "Bob", []string{"ops", "bastio-admins", "eng"}, nil); err != nil {
		t.Fatal(err)
	}
	var src string
	for _, name := range []string{"ops", "bastio-admins"} {
		if err := pool.QueryRow(ctx, `SELECT source FROM "groups" WHERE name=$1`, name).Scan(&src); err != nil || src != "local" {
			t.Fatalf("group %q source = %q (%v), want it to stay local", name, src, err)
		}
	}
	var members int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM user_groups WHERE user_id=$1::uuid AND group_id=ANY($2::uuid[])`,
		bob, []string{localID, adminLocalID}).Scan(&members)
	if members != 2 {
		t.Fatalf("local memberships after login = %d, want 2 (they must survive SSO login)", members)
	}
	// The IdP-sourced membership that DOES exist is the plain one.
	var idpGroups []string
	rows, _ := pool.Query(ctx, `SELECT g.name FROM user_groups ug JOIN "groups" g ON g.id=ug.group_id
		WHERE ug.user_id=$1::uuid AND g.source='idp'`, bob)
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		idpGroups = append(idpGroups, n)
	}
	rows.Close()
	if len(idpGroups) != 1 || idpGroups[0] != "eng" {
		t.Fatalf("idp memberships = %v, want only [eng]", idpGroups)
	}
}
