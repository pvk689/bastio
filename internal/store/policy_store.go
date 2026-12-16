package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/policy"
)

var (
	// ErrSessionNotFound means no session row matched an admin operation.
	ErrSessionNotFound = errors.New("store: session not found")
	// ErrSessionAlreadyRevoked means the admin operation is idempotent: the
	// session exists but was revoked earlier.
	ErrSessionAlreadyRevoked = errors.New("store: session already revoked")
	// ErrRuleNotFound means no rule row matched an admin operation.
	ErrRuleNotFound = errors.New("store: rule not found")
	// ErrGroupNotFound means no group row matched an admin operation.
	ErrGroupNotFound = errors.New("store: group not found")
	// ErrUserNotFound means no user row matched an admin operation.
	ErrUserNotFound = errors.New("store: user not found")
)

// PolicyStore holds the admin-facing data access used by the HTTP API.
type PolicyStore struct {
	db *pgxpool.Pool
}

func (s *PolicyStore) GroupByID(ctx context.Context, id string) (GroupRow, error) {
	var row GroupRow
	err := s.db.QueryRow(ctx, `SELECT id::text,name,source FROM "groups" WHERE id=$1::uuid`, id).Scan(&row.ID, &row.Name, &row.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return GroupRow{}, ErrGroupNotFound
	}
	return row, err
}

func NewPolicyStore(db *pgxpool.Pool) *PolicyStore { return &PolicyStore{db: db} }

// ruleColumns is shared by ListRules and GetRule so both decode the same
// shape. Keep the order in sync with scanRule.
const ruleColumns = `id::text, name, priority, effect::text, subjects_json, destinations_json,
	ports_json, protocols_json, time_window_json, device_posture_json,
	dns, full_tunnel, enabled`

// rowScanner is satisfied by pgx.Row and pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanRule decodes one rule row selected with ruleColumns.
func scanRule(row rowScanner) (policy.Rule, error) {
	var r policy.Rule
	var subjects, dests, ports, protocols, tw, posture []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Priority, &r.Effect, &subjects, &dests,
		&ports, &protocols, &tw, &posture, &r.DNS, &r.FullTunnel, &r.Enabled); err != nil {
		return policy.Rule{}, err
	}
	if err := json.Unmarshal(subjects, &r.Subjects); err != nil {
		return policy.Rule{}, fmt.Errorf("rule %s subjects: %w", r.ID, err)
	}
	if err := json.Unmarshal(dests, &r.Destinations); err != nil {
		return policy.Rule{}, fmt.Errorf("rule %s destinations: %w", r.ID, err)
	}
	if err := json.Unmarshal(ports, &r.Ports); err != nil {
		return policy.Rule{}, fmt.Errorf("rule %s ports: %w", r.ID, err)
	}
	if err := json.Unmarshal(protocols, &r.Protocols); err != nil {
		return policy.Rule{}, fmt.Errorf("rule %s protocols: %w", r.ID, err)
	}
	if len(tw) > 0 && string(tw) != "null" {
		var window policy.TimeWindow
		if err := json.Unmarshal(tw, &window); err != nil {
			return policy.Rule{}, fmt.Errorf("rule %s time window: %w", r.ID, err)
		}
		if window.Start != "" || window.End != "" || len(window.Days) > 0 {
			r.TimeWindow = &window
		}
	}
	if len(posture) > 0 && string(posture) != "null" {
		if err := json.Unmarshal(posture, &r.DevicePosture); err != nil {
			return policy.Rule{}, fmt.Errorf("rule %s posture: %w", r.ID, err)
		}
	}
	return r, nil
}

// ListRules returns all rules, including disabled ones, ordered by priority.
func (s *PolicyStore) ListRules(ctx context.Context) ([]policy.Rule, error) {
	rows, err := s.db.Query(ctx, `SELECT `+ruleColumns+` FROM rules ORDER BY priority, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []policy.Rule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRule returns one rule by ID, or ErrRuleNotFound.
func (s *PolicyStore) GetRule(ctx context.Context, id string) (policy.Rule, error) {
	r, err := scanRule(s.db.QueryRow(ctx,
		`SELECT `+ruleColumns+` FROM rules WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.Rule{}, ErrRuleNotFound
	}
	if err != nil {
		return policy.Rule{}, err
	}
	return r, nil
}

// marshalRule encodes the JSONB columns of a rule.
func marshalRule(r policy.Rule) (subjects, dests, ports, protocols, tw, posture []byte, err error) {
	if subjects, err = json.Marshal(r.Subjects); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if dests, err = json.Marshal(r.Destinations); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if ports, err = json.Marshal(r.Ports); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if protocols, err = json.Marshal(r.Protocols); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if tw, err = json.Marshal(r.TimeWindow); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if posture, err = json.Marshal(r.DevicePosture); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	return subjects, dests, ports, protocols, tw, posture, nil
}

// CreateRule inserts a rule. ID may be empty; the database generates one.
func (s *PolicyStore) CreateRule(ctx context.Context, r policy.Rule) (string, error) {
	subjects, dests, ports, protocols, tw, posture, err := marshalRule(r)
	if err != nil {
		return "", err
	}
	var id string
	err = s.db.QueryRow(ctx, `
		INSERT INTO rules (name, priority, effect, subjects_json, destinations_json,
		                   ports_json, protocols_json, time_window_json, device_posture_json,
		                   dns, full_tunnel, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text`,
		r.Name, r.Priority, r.Effect, subjects, dests, ports, protocols, tw, posture, r.DNS, r.FullTunnel, r.Enabled,
	).Scan(&id)
	return id, err
}

// updateRuleSQL replaces every mutable rule column. created_at is deliberately
// left untouched; updated_at always moves to now().
const updateRuleSQL = `
	UPDATE rules SET
		name = $2, priority = $3, effect = $4,
		subjects_json = $5, destinations_json = $6,
		ports_json = $7, protocols_json = $8,
		time_window_json = $9, device_posture_json = $10,
		dns = $11, full_tunnel = $12, enabled = $13,
		updated_at = now()
	WHERE id = $1::uuid`

// UpdateRule overwrites a rule by ID, or returns ErrRuleNotFound.
func (s *PolicyStore) UpdateRule(ctx context.Context, id string, r policy.Rule) error {
	subjects, dests, ports, protocols, tw, posture, err := marshalRule(r)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, updateRuleSQL,
		id, r.Name, r.Priority, r.Effect, subjects, dests, ports, protocols, tw, posture,
		r.DNS, r.FullTunnel, r.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRuleNotFound
	}
	return nil
}

func (s *PolicyStore) DeleteRule(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, "DELETE FROM rules WHERE id = $1::uuid", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("rule %s not found", id)
	}
	return nil
}

type UserRow struct {
	ID, Email, DisplayName, Status string
}

func (s *PolicyStore) ListUsers(ctx context.Context) ([]UserRow, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text, email, display_name, status::text FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserRow
	for rows.Next() {
		var u UserRow
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Status); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserStatus enables or disables a user. Any other status is rejected
// before touching the database.
func (s *PolicyStore) SetUserStatus(ctx context.Context, id, status string) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("status must be active or disabled")
	}
	_, err := s.SetUserStatusAndRevokeSessions(ctx, id, status)
	return err
}

func (s *PolicyStore) SetUserStatusAndRevokeSessions(ctx context.Context, id, status string) ([]SessionRow, error) {
	if status != "active" && status != "disabled" {
		return nil, fmt.Errorf("status must be active or disabled")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if status == "disabled" {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid FOR UPDATE`, id).Scan(&exists); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrUserNotFound
			}
			return nil, err
		}
		rows, err := tx.Query(ctx, strings.TrimSuffix(sessionsByUserSQL, ` ORDER BY s.issued_at DESC`)+` AND s.revoked_at IS NULL ORDER BY s.issued_at DESC FOR UPDATE OF s`, id)
		if err != nil {
			return nil, err
		}
		sessions, err := scanSessions(rows)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1::uuid`, id); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1::uuid AND revoked_at IS NULL`, id); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return sessions, nil
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET status='active' WHERE id=$1::uuid`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrUserNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}

// UserStatus returns the active/disabled status of a user.
func (s *PolicyStore) UserStatus(ctx context.Context, id string) (string, error) {
	var status string
	err := s.db.QueryRow(ctx,
		`SELECT status::text FROM users WHERE id = $1::uuid`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", err
	}
	return status, nil
}

// SessionUserStatus returns the status of the user that owns a session, so
// connect can refuse a disabled user even while an old token is still valid.
func (s *PolicyStore) SessionUserStatus(ctx context.Context, sessionID string) (string, error) {
	var status string
	err := s.db.QueryRow(ctx, `
		SELECT u.status::text
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id = $1::uuid`, sessionID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrSessionNotFound
	}
	if err != nil {
		return "", err
	}
	return status, nil
}

type GroupRow struct {
	ID, Name, Source string
}

func (s *PolicyStore) ListGroups(ctx context.Context) ([]GroupRow, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text, name, source FROM "groups" ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GroupRow
	for rows.Next() {
		var g GroupRow
		if err := rows.Scan(&g.ID, &g.Name, &g.Source); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *PolicyStore) CreateGroup(ctx context.Context, name, source string) (string, error) {
	source, err := validGroupSource(source)
	if err != nil {
		return "", err
	}
	var id string
	err = s.db.QueryRow(ctx,
		`INSERT INTO "groups" (name, source) VALUES ($1,$2) RETURNING id::text`, name, source,
	).Scan(&id)
	return id, err
}

// validGroupSource normalises and validates a group source, matching
// CreateGroup's rule: empty means local, anything else must be local or idp.
func validGroupSource(source string) (string, error) {
	if source == "" {
		return "local", nil
	}
	if source != "local" && source != "idp" {
		return "", fmt.Errorf("source must be local or idp")
	}
	return source, nil
}

// UpdateGroup renames a group and/or changes its source. The source is
// validated exactly like CreateGroup, and the group must exist.
func (s *PolicyStore) UpdateGroup(ctx context.Context, id, name, source string) error {
	source, err := validGroupSource(source)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx,
		`UPDATE "groups" SET name = $2, source = $3 WHERE id = $1::uuid`, id, name, source)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrGroupNotFound
	}
	return nil
}

// DeleteGroup removes a group; user_groups rows cascade with it.
func (s *PolicyStore) DeleteGroup(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM "groups" WHERE id = $1::uuid`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrGroupNotFound
	}
	return nil
}

// groupMembersSQL lists a group's users, ordered by email.
const groupMembersSQL = `
	SELECT u.id::text, u.email, u.display_name, u.status::text
	FROM user_groups ug
	JOIN users u ON u.id = ug.user_id
	WHERE ug.group_id = $1::uuid
	ORDER BY u.email`

// GroupMembers lists the users that belong to a group, ordered by email.
func (s *PolicyStore) GroupMembers(ctx context.Context, groupID string) ([]UserRow, error) {
	rows, err := s.db.Query(ctx, groupMembersSQL, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserRow
	for rows.Next() {
		var u UserRow
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Status); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// userEmailSQL reads the current email of a user. Admin rights come from the
// BASTIO_ADMIN_EMAILS allowlist (configured on every replica), never from a
// group, so a stale JWT must be checked against the database value.
const userEmailSQL = `SELECT email FROM users WHERE id = $1::uuid`

// UserEmail returns the email an admin decision is made against.
func (s *PolicyStore) UserEmail(ctx context.Context, userID string) (string, error) {
	var email string
	if err := s.db.QueryRow(ctx, userEmailSQL, userID).Scan(&email); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrUserNotFound
		}
		return "", err
	}
	return email, nil
}

// SetGroupMembers replaces the whole membership of a group in one transaction.
// The group and every listed user must exist; an empty slice clears the group.
func (s *PolicyStore) SetGroupMembers(ctx context.Context, groupID string, userIDs []string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx,
		`SELECT true FROM "groups" WHERE id = $1::uuid`, groupID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGroupNotFound
		}
		return err
	}

	// Deduplicate before touching the table: a repeated ID would otherwise
	// trip the (user_id, group_id) primary key.
	seen := make(map[string]bool, len(userIDs))
	unique := make([]string, 0, len(userIDs))
	for _, userID := range userIDs {
		if seen[userID] {
			continue
		}
		seen[userID] = true
		unique = append(unique, userID)
	}
	for _, userID := range unique {
		var found bool
		if err := tx.QueryRow(ctx,
			`SELECT true FROM users WHERE id = $1::uuid`, userID).Scan(&found); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUserNotFound
			}
			return err
		}
	}

	if _, err := tx.Exec(ctx,
		`DELETE FROM user_groups WHERE group_id = $1::uuid`, groupID); err != nil {
		return err
	}
	for _, userID := range unique {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_groups (user_id, group_id) VALUES ($1::uuid, $2::uuid)
			 ON CONFLICT DO NOTHING`, userID, groupID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SessionPeerInfo is one WireGuard profile of a session: a peer row plus the
// gateway it belongs to (empty gateway fields mean the embedded local gateway).
// AssignedIPv6 is derived from AssignedIP with the fixed peer ULA prefix.
type SessionPeerInfo struct {
	ID            string         `json:"ID"`
	Telemetry     *PeerTelemetry `json:"Telemetry,omitempty"`
	PublicKey     string
	AssignedIP    string
	AssignedIPv6  string
	GatewayID     string
	GatewayName   string
	GatewayRegion string
	GatewayStatus string
	CreatedAt     time.Time
}

type PeerTelemetry struct {
	RXBytes         int64      `json:"RXBytes"`
	TXBytes         int64      `json:"TXBytes"`
	LastHandshakeAt *time.Time `json:"LastHandshakeAt"`
	ObservedAt      time.Time  `json:"ObservedAt"`
}

type TelemetryOwner struct {
	PeerID, GatewayID string
	Active            bool
}

func (s *PolicyStore) PeerTelemetryOwners(ctx context.Context, gatewayID string, ids []string) (map[string]TelemetryOwner, error) {
	if len(ids) == 0 {
		return map[string]TelemetryOwner{}, nil
	}
	rows, err := s.db.Query(ctx, `SELECT p.id::text, COALESCE(p.gateway_id::text,''),
	       (ss.revoked_at IS NULL AND ss.expires_at > now() AND u.status = 'active')
	FROM peers p JOIN sessions ss ON ss.id=p.session_id JOIN users u ON u.id=ss.user_id
	WHERE p.id=ANY($2::uuid[]) AND p.gateway_id=$1::uuid`, gatewayID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]TelemetryOwner, len(ids))
	for rows.Next() {
		var v TelemetryOwner
		if err := rows.Scan(&v.PeerID, &v.GatewayID, &v.Active); err != nil {
			return nil, err
		}
		out[v.PeerID] = v
	}
	return out, rows.Err()
}

type SessionRow struct {
	ID, UserID, UserEmail string
	UserDisplayName       string
	UserStatus            string
	IssuedAt, ExpiresAt   time.Time
	Revoked               bool
	RevokedAt             *time.Time
	PeerIP                string
	PolicyVersion         int
	Peers                 []SessionPeerInfo
}

type SessionPageFilter struct {
	Limit          int
	BeforeIssuedAt time.Time
	BeforeID       string
	Search         string
	State          string
	GatewayID      string
	Embedded       bool
}

type SessionPage struct {
	Items           []SessionRow
	NextIssuedAt    time.Time
	NextID          string
	HasMore         bool
	Total           int
	Filtered        int
	Active          int
	Expired         int
	Revoked         int
	FilteredActive  int
	FilteredExpired int
	FilteredRevoked int
}

func (p SessionPage) Cursor() (time.Time, string) { return p.NextIssuedAt, p.NextID }

// DashboardCounts is an unbounded database snapshot; it is not derived from
// the paged admin sessions response.
type DashboardCounts struct {
	UsersTotal, UsersActive, UsersDisabled    int
	SessionsActive, PeersActive, RulesEnabled int
}

const dashboardCountsSQL = `
	SELECT
	 (SELECT count(*) FROM users),
	 (SELECT count(*) FROM users WHERE status = 'active'),
	 (SELECT count(*) FROM users WHERE status = 'disabled'),
	 (SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > now()),
	 (SELECT count(*) FROM peers p JOIN sessions s ON s.id = p.session_id
	  WHERE s.revoked_at IS NULL AND s.expires_at > now()),
	 (SELECT count(*) FROM rules WHERE enabled)`

func (s *PolicyStore) DashboardCounts(ctx context.Context) (DashboardCounts, error) {
	var out DashboardCounts
	err := s.db.QueryRow(ctx, dashboardCountsSQL).Scan(
		&out.UsersTotal, &out.UsersActive, &out.UsersDisabled,
		&out.SessionsActive, &out.PeersActive, &out.RulesEnabled)
	return out, err
}

// sessionSelect is shared by Sessions and SessionsByUser so both return the
// same columns in the same order. Peers are aggregated per session in one
// query so multi-gateway sessions show every profile instead of only the
// legacy sessions.peer_id pointer.
const sessionSelect = `
	SELECT s.id::text, s.user_id::text, u.email, COALESCE(u.display_name,''),
	       u.status::text, s.issued_at, s.expires_at,
	       s.revoked_at IS NOT NULL, s.revoked_at,
	       COALESCE(p.assigned_ip::text,''), s.policy_version,
	       COALESCE((
		         SELECT json_agg(json_build_object(
		           'ID', pp.id::text,
	           'PublicKey', pp.public_key,
	           'AssignedIP', pp.assigned_ip::text,
	           'GatewayID', COALESCE(pp.gateway_id::text,''),
	           'GatewayName', COALESCE(g.name,''),
	           'GatewayRegion', COALESCE(g.region,''),
	           'GatewayStatus', COALESCE(g.status,''),
	           'CreatedAt', pp.created_at
	         ) ORDER BY pp.created_at, pp.id)
	         FROM peers pp LEFT JOIN gateways g ON g.id = pp.gateway_id
	         WHERE pp.session_id = s.id
	       ), '[]'::json)::text
	FROM sessions s JOIN users u ON u.id = s.user_id
	LEFT JOIN peers p ON p.id = s.peer_id`

// peerIPv6For returns the derived ULA IPv6 for an IPv4 inet string such as
// "10.42.0.2" or "10.42.0.2/32".
func peerIPv6For(inet string) string {
	host := strings.TrimSpace(inet)
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	v4 := net.ParseIP(host).To4()
	if v4 == nil {
		return ""
	}
	if v6 := peer.PeerIPv6(v4); v6 != nil {
		return v6.String()
	}
	return ""
}

func scanSessions(rows pgx.Rows) ([]SessionRow, error) {
	defer rows.Close()
	var out []SessionRow
	for rows.Next() {
		var r SessionRow
		var peersJSON []byte
		if err := rows.Scan(&r.ID, &r.UserID, &r.UserEmail, &r.UserDisplayName, &r.UserStatus,
			&r.IssuedAt, &r.ExpiresAt, &r.Revoked, &r.RevokedAt, &r.PeerIP, &r.PolicyVersion,
			&peersJSON); err != nil {
			return nil, err
		}
		if len(peersJSON) > 0 {
			if err := json.Unmarshal(peersJSON, &r.Peers); err != nil {
				return nil, fmt.Errorf("session %s peers: %w", r.ID, err)
			}
		}
		if r.Peers == nil {
			r.Peers = []SessionPeerInfo{}
		}
		for i := range r.Peers {
			r.Peers[i].AssignedIPv6 = peerIPv6For(r.Peers[i].AssignedIP)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PolicyStore) Sessions(ctx context.Context, limit int) ([]SessionRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, sessionSelect+` ORDER BY s.issued_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return scanSessions(rows)
}

func (s *PolicyStore) SessionsPage(ctx context.Context, f SessionPageFilter) (SessionPage, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if !utf8.ValidString(f.Search) || len(f.Search) > 200 {
		return SessionPage{}, fmt.Errorf("invalid session search")
	}
	if f.State == "all" {
		f.State = ""
	}
	if f.State != "" && f.State != "active" && f.State != "expired" && f.State != "revoked" {
		return SessionPage{}, fmt.Errorf("invalid session state")
	}
	if f.GatewayID != "" && !validStoreUUID(f.GatewayID) {
		return SessionPage{}, fmt.Errorf("invalid gateway id")
	}
	if f.GatewayID != "" {
		f.GatewayID = strings.ToLower(f.GatewayID)
	}
	if f.BeforeIssuedAt.IsZero() != (f.BeforeID == "") || (f.BeforeID != "" && !validStoreUUID(f.BeforeID)) {
		return SessionPage{}, fmt.Errorf("invalid session cursor")
	}
	if f.BeforeID != "" {
		f.BeforeID = strings.ToLower(f.BeforeID)
	}
	if !f.BeforeIssuedAt.IsZero() && f.BeforeIssuedAt.After(time.Now()) {
		return SessionPage{}, fmt.Errorf("invalid session cursor timestamp")
	}
	ipv4Search := derivedIPv4Search(f.Search)
	where := ` WHERE (($1 = '' OR s.id::text ILIKE '%'||$1||'%' OR u.email ILIKE '%'||$1||'%' OR u.display_name ILIKE '%'||$1||'%' OR EXISTS (
		SELECT 1 FROM peers pp LEFT JOIN gateways gg ON gg.id=pp.gateway_id
		WHERE pp.session_id=s.id AND (pp.public_key ILIKE '%'||$1||'%' OR pp.assigned_ip::text ILIKE '%'||$1||'%' OR COALESCE(gg.name,'') ILIKE '%'||$1||'%' OR COALESCE(gg.region,'') ILIKE '%'||$1||'%' OR COALESCE(gg.status,'') ILIKE '%'||$1||'%')) OR EXISTS (
		SELECT 1 FROM user_groups ug JOIN "groups" gr ON gr.id=ug.group_id WHERE ug.user_id=s.user_id AND gr.name ILIKE '%'||$1||'%') OR ($5::inet IS NOT NULL AND EXISTS (SELECT 1 FROM peers pp WHERE pp.session_id=s.id AND pp.assigned_ip=$5::inet))) )
	 AND ($2 = '' OR EXISTS (SELECT 1 FROM peers pp WHERE pp.session_id=s.id AND pp.gateway_id=NULLIF($2,'')::uuid))
	 AND ($3 = '' OR ($3='active' AND s.revoked_at IS NULL AND s.expires_at>now()) OR ($3='expired' AND s.revoked_at IS NULL AND s.expires_at<=now()) OR ($3='revoked' AND s.revoked_at IS NOT NULL))
	 AND (NOT $4 OR EXISTS (SELECT 1 FROM peers pp WHERE pp.session_id=s.id AND pp.gateway_id IS NULL))`
	var page SessionPage
	if err := s.db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL AND expires_at>now()), count(*) FILTER (WHERE revoked_at IS NULL AND expires_at<=now()), count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM sessions`).Scan(&page.Total, &page.Active, &page.Expired, &page.Revoked); err != nil {
		return page, err
	}
	countSQL := `SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id` + where
	if err := s.db.QueryRow(ctx, countSQL, f.Search, f.GatewayID, f.State, f.Embedded, optionalIPv4(ipv4Search)).Scan(&page.Filtered); err != nil {
		return page, err
	}
	filteredSQL := `SELECT count(*) FILTER (WHERE s.revoked_at IS NULL AND s.expires_at>now()), count(*) FILTER (WHERE s.revoked_at IS NULL AND s.expires_at<=now()), count(*) FILTER (WHERE s.revoked_at IS NOT NULL) FROM sessions s JOIN users u ON u.id=s.user_id` + where
	if err := s.db.QueryRow(ctx, filteredSQL, f.Search, f.GatewayID, f.State, f.Embedded, optionalIPv4(ipv4Search)).Scan(&page.FilteredActive, &page.FilteredExpired, &page.FilteredRevoked); err != nil {
		return page, err
	}
	query := `SELECT s.id::text, s.user_id::text, u.email, COALESCE(u.display_name,''),
	 u.status::text, s.issued_at, s.expires_at, s.revoked_at IS NOT NULL, s.revoked_at,
	 COALESCE(p.assigned_ip::text,''), s.policy_version,
		 COALESCE((SELECT json_agg(json_build_object('ID',pp.id::text,'PublicKey',pp.public_key,'AssignedIP',pp.assigned_ip::text,'GatewayID',COALESCE(g.id::text,''),'GatewayName',COALESCE(g.name,''),'GatewayRegion',COALESCE(g.region,''),'GatewayStatus',COALESCE(g.status,''),'CreatedAt',pp.created_at) ORDER BY pp.created_at,pp.id) FROM peers pp LEFT JOIN gateways g ON g.id=pp.gateway_id WHERE pp.session_id=s.id),'[]'::json)::text
		 FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN peers p ON p.id=s.peer_id` + where + ` AND ($6::timestamptz IS NULL OR (s.issued_at,s.id)<($6::timestamptz,NULLIF($7,'')::uuid)) ORDER BY s.issued_at DESC,s.id DESC LIMIT $8`
	var cursor any
	if !f.BeforeIssuedAt.IsZero() {
		cursor = f.BeforeIssuedAt
	}
	rows, err := s.db.Query(ctx, query, f.Search, f.GatewayID, f.State, f.Embedded, optionalIPv4(ipv4Search), cursor, f.BeforeID, f.Limit+1)
	if err != nil {
		return page, err
	}
	items, err := scanSessions(rows)
	if err != nil {
		return page, err
	}
	page.HasMore = len(items) > f.Limit
	if page.HasMore {
		items = items[:f.Limit]
	}
	page.Items = items
	if len(items) > 0 {
		last := items[len(items)-1]
		page.NextIssuedAt = last.IssuedAt
		page.NextID = last.ID
	}
	return page, nil
}

// derivedIPv4Search maps only a canonical peer IPv6 back to its IPv4 lease.
// Rechecking through PeerIPv6 prevents arbitrary IPv6 values from becoming a
// second interpretation of the search string.
func derivedIPv4Search(search string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(search))
	if err != nil || !ip.Is6() || ip.Is4In6() {
		return ""
	}
	b := ip.As16()
	var v4 [4]byte
	copy(v4[:], b[12:])
	derived := peer.PeerIPv6(net.IP(v4[:]))
	if derived == nil || netip.AddrFrom16([16]byte(derived)) != ip {
		return ""
	}
	return netip.AddrFrom4(v4).String()
}

func optionalIPv4(ip string) any {
	if ip == "" {
		return nil
	}
	return ip
}

func validStoreUUID(v string) bool {
	v = strings.ReplaceAll(v, "-", "")
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// sessionsByUserSQL lists every session of one user, newest first.
const sessionsByUserSQL = sessionSelect + ` WHERE s.user_id = $1::uuid ORDER BY s.issued_at DESC`

// SessionsByUser lists every session of one user, newest first.
func (s *PolicyStore) SessionsByUser(ctx context.Context, userID string) ([]SessionRow, error) {
	rows, err := s.db.Query(ctx, sessionsByUserSQL, userID)
	if err != nil {
		return nil, err
	}
	return scanSessions(rows)
}

// RevokeSession is idempotent: a second call reports ErrSessionAlreadyRevoked
// so the admin API can answer 200 instead of 404.
func (s *PolicyStore) RevokeSession(ctx context.Context, id string) error {
	var revoked bool
	err := s.db.QueryRow(ctx,
		`SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1::uuid`, id).Scan(&revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionNotFound
	}
	if err != nil {
		return err
	}
	if revoked {
		return ErrSessionAlreadyRevoked
	}
	tag, err := s.db.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE id = $1::uuid AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// A concurrent admin revoked it between the SELECT and UPDATE.
		return ErrSessionAlreadyRevoked
	}
	return nil
}

// PeerLease identifies the IP lease held by one peer of a session.
type PeerLease struct {
	GatewayID string
	IP        string
}

// LeasesBySessionID returns every IP lease linked to a session, including
// revoked sessions whose peers are waiting for the reaper.
func (s *PolicyStore) LeasesBySessionID(ctx context.Context, sessionID string) ([]PeerLease, error) {
	rows, err := s.db.Query(ctx, `
		SELECT COALESCE(p.gateway_id::text, ''), p.assigned_ip::text
		FROM peers p JOIN sessions s ON (p.session_id = s.id OR p.id = s.peer_id)
		WHERE s.id = $1::uuid`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeerLease
	for rows.Next() {
		var lease PeerLease
		if err := rows.Scan(&lease.GatewayID, &lease.IP); err != nil {
			return nil, err
		}
		out = append(out, lease)
	}
	return out, rows.Err()
}

// ActivePeer is a live peer whose server-side firewall must be reconciled
// after a policy change. Groups and posture are the trusted IdP values from
// users/groups, never client-supplied headers.
type ActivePeer struct {
	ID        string
	SessionID string
	UserID    string
	PublicKey string
	IP        string
	GatewayID string // empty for the embedded local gateway
	Groups    []string
	Posture   map[string]string
	// ExpiresAt is the session expiry; leases are kept alive until then.
	ExpiresAt time.Time
	// FwDigest is the digest of the firewall policy last pushed to this peer
	// (empty when never recorded); reconcile only re-applies on change.
	FwDigest string
}

// ActivePeers returns every non-revoked, non-expired session that owns a peer,
// together with the identity needed to re-evaluate policy for that peer. It is
// used after an admin rule change to re-apply the firewall in place, instead
// of waiting for the client to reconnect.
func (s *PolicyStore) ActivePeers(ctx context.Context) ([]ActivePeer, error) {
	rows, err := s.db.Query(ctx, `
		SELECT s.id::text, s.user_id::text, p.id::text, p.public_key, p.assigned_ip::text,
		       COALESCE(p.gateway_id::text, ''),
		       COALESCE(array_agg(g.name) FILTER (WHERE g.name IS NOT NULL), '{}'::text[]),
		       COALESCE(u.device_posture, '{}'::jsonb),
		       s.expires_at, p.fw_digest
		FROM sessions s
		JOIN peers p ON (p.session_id = s.id OR p.id = s.peer_id)
		JOIN users u ON u.id = s.user_id
		LEFT JOIN user_groups ug ON ug.user_id = s.user_id
		LEFT JOIN "groups" g ON g.id = ug.group_id
		WHERE s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())
		GROUP BY s.id, s.user_id, p.id, p.public_key, p.assigned_ip, p.gateway_id, u.device_posture,
		         s.expires_at, p.fw_digest
		ORDER BY s.issued_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActivePeer
	for rows.Next() {
		var p ActivePeer
		var posture []byte
		if err := rows.Scan(&p.SessionID, &p.UserID, &p.ID, &p.PublicKey, &p.IP,
			&p.GatewayID, &p.Groups, &posture, &p.ExpiresAt, &p.FwDigest); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(posture, &p.Posture); err != nil {
			return nil, fmt.Errorf("store: decode device posture: %w", err)
		}
		if p.Posture == nil {
			p.Posture = map[string]string{}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type AuditRow struct {
	ID                           int64
	Actor, ActorEmail, ActorName string
	Action, Target               string
	Metadata                     json.RawMessage
	CreatedAt                    time.Time
}

// AuditFilter narrows the admin audit listing. Zero values mean "unset"; From
// and To bound created_at (inclusive), Before is an exclusive id cursor for
// loading older events.
type AuditFilter struct {
	Action  string
	Actor   string
	Target  string
	Outcome string
	From    time.Time
	To      time.Time
	Before  int64
	Limit   int
}

// auditSelect is shared by Audit, AuditByAction and AuditQuery. The actor is
// joined to users without aliasing audit_events so the action/id filters stay
// readable and unambiguous.
const auditSelect = `
	SELECT audit_events.id, COALESCE(audit_events.actor_id::text,''),
	       COALESCE(u.email,''), COALESCE(u.display_name,''),
	       audit_events.action, audit_events.target, audit_events.metadata, audit_events.created_at
	FROM audit_events
	LEFT JOIN (SELECT id AS user_id, email, display_name FROM users) u
	  ON u.user_id = audit_events.actor_id`

func scanAudit(rows pgx.Rows) ([]AuditRow, error) {
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var a AuditRow
		if err := rows.Scan(&a.ID, &a.Actor, &a.ActorEmail, &a.ActorName,
			&a.Action, &a.Target, &a.Metadata, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *PolicyStore) Audit(ctx context.Context, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, auditSelect+` ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return scanAudit(rows)
}

// auditByActionSQL filters audit events by action, newest first.
const auditByActionSQL = auditSelect + ` WHERE action = $1 ORDER BY id DESC LIMIT $2`

// AuditByAction lists audit events with one action. An empty action falls back
// to the unfiltered Audit listing.
func (s *PolicyStore) AuditByAction(ctx context.Context, action string, limit int) ([]AuditRow, error) {
	if action == "" {
		return s.Audit(ctx, limit)
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, auditByActionSQL, action, limit)
	if err != nil {
		return nil, err
	}
	return scanAudit(rows)
}

// auditQuerySQL supports optional action/actor/target/time filters and keyset
// pagination. Actor matches an exact user id or a case-insensitive substring of
// the actor's email/display name; target is a case-insensitive substring.
const auditQuerySQL = auditSelect + `
	WHERE ($1 = '' OR action = $1)
	  AND ($2 = '' OR actor_id::text = $2
	       OR strpos(lower(COALESCE(u.email,'')), lower($2)) > 0
	       OR strpos(lower(COALESCE(u.display_name,'')), lower($2)) > 0
	       OR strpos(actor_id::text, lower($2)) > 0)
	  AND ($3 = '' OR strpos(lower(target), lower($3)) > 0)
	  AND ($4 = '' OR metadata->>'outcome' = $4)
	  AND ($5::timestamptz IS NULL OR created_at >= $5)
	  AND ($6::timestamptz IS NULL OR created_at <= $6)
	  AND ($7::bigint IS NULL OR id < $7)
	ORDER BY id DESC LIMIT $8`

// AuditQuery lists audit events matching f, newest first. The API asks for one
// extra row (limit+1) to detect whether older pages exist without a count
// query, so this method allows that 501-row probe while clamping larger limits.
func (s *PolicyStore) AuditQuery(ctx context.Context, f AuditFilter) ([]AuditRow, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	} else if f.Limit > 501 {
		f.Limit = 501
	}
	var from, to, before any
	if !f.From.IsZero() {
		from = f.From
	}
	if !f.To.IsZero() {
		to = f.To
	}
	if f.Before > 0 {
		before = f.Before
	}
	rows, err := s.db.Query(ctx, auditQuerySQL,
		f.Action, f.Actor, f.Target, f.Outcome, from, to, before, f.Limit)
	if err != nil {
		return nil, err
	}
	return scanAudit(rows)
}

func (s *PolicyStore) RecordAudit(ctx context.Context, actor *string, action, target string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	b, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx,
		`INSERT INTO audit_events (actor_id, action, target, metadata) VALUES ($1,$2,$3,$4::jsonb)`,
		actor, action, target, string(b))
	return err
}

// SessionIDByTokenHash resolves the internal access token to its session row.
func (s *PolicyStore) SessionIDByTokenHash(ctx context.Context, hash string) (string, error) {
	var id string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM sessions WHERE token_hash = $1`, hash).Scan(&id)
	return id, err
}

// PeerBySessionID returns the public key and IP of the session's primary peer
// (profile index 0). Empty strings mean the session has no peer yet. Cleanup
// must use PeersBySessionID instead: one session can own one peer per gateway,
// all sharing the same client public key.
func (s *PolicyStore) PeerBySessionID(ctx context.Context, sessionID string) (publicKey, ip string, err error) {
	err = s.db.QueryRow(ctx, `
		SELECT COALESCE(p.public_key, ''), COALESCE(p.assigned_ip::text, '')
		FROM sessions s
		LEFT JOIN peers p ON (p.id = s.peer_id OR p.session_id = s.id)
		WHERE s.id = $1::uuid LIMIT 1`, sessionID).Scan(&publicKey, &ip)
	return
}

// SessionPeer is one WireGuard profile of a session. GatewayID is empty for
// the embedded local gateway; every profile shares the client's public key
// but has its own IP lease from that gateway's subnet.
type SessionPeer struct {
	ID        string
	PublicKey string
	IP        string
	GatewayID string
}

// PeersBySessionID returns every peer linked to a session, in creation order
// (profile 0 first). Migration 0006 backfilled session_id and removed orphans,
// so every live peer can be found through this column alone. All disconnect,
// revoke, disable and rollback paths use this method so no lease or gateway
// command is left behind.
func (s *PolicyStore) PeersBySessionID(ctx context.Context, sessionID string) ([]SessionPeer, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id::text, public_key, assigned_ip::text, COALESCE(gateway_id::text, '')
		FROM peers WHERE session_id = $1::uuid
		ORDER BY created_at, id`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionPeer
	for rows.Next() {
		var p SessionPeer
		if err := rows.Scan(&p.ID, &p.PublicKey, &p.IP, &p.GatewayID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// InsertPeer records a peer and links it to the session in one transaction.
// gatewayID may be empty for the embedded local gateway. Several peers of one
// session share a public key; sessions.peer_id keeps pointing at the first
// (primary) profile so legacy readers still see a single address.
func (s *PolicyStore) InsertPeer(ctx context.Context, publicKey, ip, sessionID, gatewayID string, version int) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var peerID string
	var gateway any
	if gatewayID != "" {
		gateway = gatewayID
	}
	// session_id must be written at creation time. Otherwise cleanup paths
	// (disconnect/reaper) can only see the peer referenced by sessions.peer_id,
	// and a second POST /sessions would orphan the previous peer forever.
	if err := tx.QueryRow(ctx,
		`INSERT INTO peers (public_key, assigned_ip, gateway_id, session_id)
		 VALUES ($1,$2::inet,$3::uuid,$4::uuid) RETURNING id::text`,
		publicKey, ip, gateway, sessionID).Scan(&peerID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE sessions SET peer_id = COALESCE(peer_id, $1::uuid), policy_version = $2
		 WHERE id = $3::uuid`,
		peerID, version, sessionID); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return peerID, nil
}

// DeletePeers removes the given peer rows of a session (identified by their
// IP, which is unique) and returns the rows it actually deleted. Whoever gets
// a row back owns its follow-up (lease release): the delete is the claim, so
// two concurrent cleanups (a retried request, the reaper on another replica)
// never both release the same lease. Rows are matched by session and address,
// never by public key: a key is only unique per gateway, and deleting by key
// removed other sessions' peers.
func (s *PolicyStore) DeletePeers(ctx context.Context, sessionID string, ips []string) ([]SessionPeer, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	peerIDs := make([]string, 0, len(ips))
	legacyIPs := make([]string, 0, len(ips))
	for _, value := range ips {
		if strings.HasPrefix(value, "id:") {
			peerIDs = append(peerIDs, strings.TrimPrefix(value, "id:"))
		} else {
			legacyIPs = append(legacyIPs, value)
		}
	}
	rows, err := s.db.Query(ctx, `
		DELETE FROM peers
		WHERE session_id = $1::uuid AND (id = ANY($2::uuid[]) OR assigned_ip = ANY($3::inet[]))
		RETURNING id::text, public_key, assigned_ip::text, COALESCE(gateway_id::text, '')`, sessionID, peerIDs, legacyIPs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionPeer
	for rows.Next() {
		var p SessionPeer
		if err := rows.Scan(&p.ID, &p.PublicKey, &p.IP, &p.GatewayID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PeerSessionByIP returns the session that owns the peer row with this
// address, or pgx.ErrNoRows. It is used to repair a lease whose Redis key was
// lost while its peer row survived.
func (s *PolicyStore) PeerSessionByIP(ctx context.Context, ip string) (string, error) {
	var id string
	err := s.db.QueryRow(ctx,
		`SELECT COALESCE(session_id::text, '') FROM peers WHERE assigned_ip = $1::inet`, ip).Scan(&id)
	return id, err
}

// SessionIDByPeerKey returns the session that already uses this WireGuard
// public key on any gateway, or pgx.ErrNoRows when the key is unused.
func (s *PolicyStore) SessionIDByPeerKey(ctx context.Context, publicKey string) (string, error) {
	var id string
	err := s.db.QueryRow(ctx,
		`SELECT COALESCE(session_id::text, '') FROM peers WHERE public_key = $1 LIMIT 1`, publicKey).Scan(&id)
	return id, err
}

// SetPeerFirewallDigest records the digest of the firewall policy last pushed
// to the peer with this address.
func (s *PolicyStore) SetPeerFirewallDigest(ctx context.Context, ip, digest string) error {
	_, err := s.db.Exec(ctx, `UPDATE peers SET fw_digest = $2 WHERE assigned_ip = $1::inet`, ip, digest)
	return err
}
