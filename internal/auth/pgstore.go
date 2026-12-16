package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// pgStore implements Store on the schema from
// internal/store/migrations/0001_init.up.sql.
type pgStore struct {
	db *pgxpool.Pool
}

type tokenHashKey struct{}

// withTokenHash attaches the hash of the freshly issued internal access
// token to the context so CreateSession can persist it in sessions.token_hash.
func withTokenHash(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, tokenHashKey{}, hash)
}

func tokenHashFromContext(ctx context.Context) string {
	h, _ := ctx.Value(tokenHashKey{}).(string)
	return h
}

// UpsertUser inserts or updates a user by OIDC subject. Only the profile
// fields are refreshed: group memberships are assigned by an administrator
// (there are no IdP groups any more) and device posture is no longer populated,
// so an existing value stays readable for rules created before posture was
// dropped.
func (p *pgStore) UpsertUser(ctx context.Context, sub, email, name string) (string, error) {
	var userID string
	err := p.db.QueryRow(ctx, `
		INSERT INTO users (external_subject, email, display_name, last_login_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (external_subject) DO UPDATE
			SET email = EXCLUDED.email,
			    display_name = EXCLUDED.display_name,
			    last_login_at = now()
		RETURNING id`, sub, email, name).Scan(&userID)
	if err != nil {
		return "", fmt.Errorf("auth: upsert user row: %w", err)
	}
	return userID, nil
}

// CreateSession stores a new session; sessions.token_hash holds the hash of
// the internal access token supplied through withTokenHash.
func (p *pgStore) CreateSession(ctx context.Context, userID string, expiresAt time.Time) (string, error) {
	hash := tokenHashFromContext(ctx)
	if hash == "" {
		random, err := randomToken()
		if err != nil {
			return "", err
		}
		hash = hashToken(random)
	}
	return p.CreateSessionIfActive(ctx, userID, expiresAt, hash)
}

func (p *pgStore) CreateSessionIfActive(ctx context.Context, userID string, expiresAt time.Time, hash string) (string, error) {
	tx, err := p.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var status string
	if err := tx.QueryRow(ctx, `SELECT status::text FROM users WHERE id=$1::uuid FOR UPDATE`, userID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrInvalidToken
		}
		return "", err
	}
	if status != "active" {
		return "", ErrUserDisabled
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO sessions(user_id,token_hash,expires_at) VALUES($1::uuid,$2,$3) RETURNING id::text`, userID, hash, expiresAt).Scan(&id); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return id, nil
}

// GetSession loads the user, expiry and revocation state of a session.
// UpdateTokenHash keeps sessions.token_hash in sync after a token rotation,
// so the API can resolve the session that owns the current access token.
func (p *pgStore) UpdateTokenHash(ctx context.Context, sessionID, hash string) error {
	_, err := p.db.Exec(ctx, `UPDATE sessions SET token_hash = $2 WHERE id = $1::uuid`, sessionID, hash)
	return err
}

func (p *pgStore) GetSession(ctx context.Context, sessionID string) (string, time.Time, bool, error) {
	var (
		userID    string
		expiresAt time.Time
		revoked   bool
	)
	err := p.db.QueryRow(ctx, `
		SELECT user_id::text, expires_at, revoked_at IS NOT NULL
		FROM sessions WHERE id = $1::uuid`, sessionID).Scan(&userID, &expiresAt, &revoked)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", time.Time{}, false, fmt.Errorf("auth: session not found: %w", err)
		}
		return "", time.Time{}, false, fmt.Errorf("auth: get session: %w", err)
	}
	return userID, expiresAt, revoked, nil
}

// RevokeSession marks a single session revoked.
func (p *pgStore) RevokeSession(ctx context.Context, sessionID string) error {
	if _, err := p.db.Exec(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE id = $1::uuid AND revoked_at IS NULL`, sessionID); err != nil {
		return fmt.Errorf("auth: revoke session: %w", err)
	}
	return nil
}

// RevokeAllSessions marks all active sessions of a user revoked.
func (p *pgStore) RevokeAllSessions(ctx context.Context, userID string) error {
	if _, err := p.db.Exec(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1::uuid AND revoked_at IS NULL`, userID); err != nil {
		return fmt.Errorf("auth: revoke all sessions: %w", err)
	}
	return nil
}

// Identity loads the profile, the current group names and the legacy device
// posture of a user. Groups are local memberships an admin assigned; posture is
// empty for every account created after the Google migration.
func (p *pgStore) Identity(ctx context.Context, userID string) (*Identity, error) {
	var identity Identity
	var posture []byte
	err := p.db.QueryRow(ctx, `
		SELECT u.id::text, u.email, u.display_name,
		       COALESCE(u.device_posture, '{}'::jsonb),
		       COALESCE(array_agg(g.name) FILTER (WHERE g.name IS NOT NULL), '{}'::text[])
		FROM users u
		LEFT JOIN user_groups ug ON ug.user_id = u.id
		LEFT JOIN "groups" g ON g.id = ug.group_id
		WHERE u.id = $1::uuid
		GROUP BY u.id`, userID).Scan(
		&identity.UserID, &identity.Email, &identity.DisplayName, &posture, &identity.Groups)
	if err != nil {
		return nil, fmt.Errorf("auth: load identity: %w", err)
	}
	if err := json.Unmarshal(posture, &identity.DevicePosture); err != nil {
		return nil, fmt.Errorf("auth: decode device posture: %w", err)
	}
	return &identity, nil
}

// UserStatus returns the account status ("active" or "disabled").
func (p *pgStore) UserStatus(ctx context.Context, userID string) (string, error) {
	var status string
	if err := p.db.QueryRow(ctx,
		`SELECT status::text FROM users WHERE id = $1::uuid`, userID).Scan(&status); err != nil {
		return "", fmt.Errorf("auth: user status: %w", err)
	}
	return status, nil
}

// ExtendSession moves the expiry of an unrevoked session (refresh rotation).
func (p *pgStore) ExtendSession(ctx context.Context, sessionID string, expiresAt time.Time) error {
	tag, err := p.db.Exec(ctx, `
		UPDATE sessions SET expires_at = $2
		WHERE id = $1::uuid AND revoked_at IS NULL`, sessionID, expiresAt)
	if err != nil {
		return fmt.Errorf("auth: extend session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidToken
	}
	return nil
}

// TokenHashBySessionID returns the hash of the session's current access token.
func (p *pgStore) TokenHashBySessionID(ctx context.Context, sessionID string) (string, error) {
	var hash string
	if err := p.db.QueryRow(ctx,
		`SELECT token_hash FROM sessions WHERE id = $1::uuid`, sessionID).Scan(&hash); err != nil {
		return "", fmt.Errorf("auth: session token hash: %w", err)
	}
	return hash, nil
}
