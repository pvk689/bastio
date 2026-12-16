package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pvk689/bastio/internal/policy"
)

var (
	// ErrGatewayNameConflict means a different gateway token already owns
	// the requested name.
	ErrGatewayNameConflict = errors.New("store: gateway name already registered")
	// ErrGatewayNotFound means no gateway row matched an admin operation.
	ErrGatewayNotFound = errors.New("store: gateway not found")
	// ErrGatewayHasPeers guards deletion of a gateway with live peers.
	ErrGatewayHasPeers = errors.New("store: gateway still has active peers")

	// IsGatewayNameConflict recognises the raw unique violation as a fallback
	// for concurrent registrations that pass the pre-check.
	IsGatewayNameConflict = func(err error) bool {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code == "23505" && strings.Contains(pgErr.ConstraintName, "gateways_name")
		}
		return false
	}
)

// Gateway describes a remote WireGuard gateway registered with the control plane.
// Destinations are the CIDRs this gateway can actually reach (comma-separated
// in BASTIO_GW_DESTINATIONS on the agent); an empty list means the gateway did
// not declare any and keeps the legacy behaviour of enforcing the whole policy.
type Gateway struct {
	ID           string
	Name         string
	Region       string
	Endpoint     string
	PublicKey    string
	Subnet       string
	Interface    string
	Destinations []string
	// AutoConnect is an admin-controlled opt-in for automatic selection.
	// Client requests that name no gateway use only auto-connect gateways;
	// agent re-registration never changes this flag.
	AutoConnect bool
	Status      string
	// HealthStatus is an API presentation of status plus configured heartbeat freshness.
	HealthStatus string
	LastSeen     time.Time
	// FailedCommands counts dead-lettered commands (given up by the agent);
	// an operator should look at them.
	FailedCommands int
}

// GatewayCommand is a queued operation for a gateway agent.
type GatewayCommand struct {
	ID      int64
	Kind    string
	Payload json.RawMessage
}

// GatewayStore manages gateway registration, heartbeats and the command queue.
type GatewayStore struct{ db *pgxpool.Pool }

func NewGatewayStore(db *pgxpool.Pool) *GatewayStore { return &GatewayStore{db: db} }

func hashGatewayToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

const gatewayColumns = `
	id::text, name, region, endpoint, public_key, subnet, interface,
	COALESCE(destinations, '{}'::text[]), auto_connect, status,
	COALESCE(EXTRACT(EPOCH FROM last_seen)::bigint, 0),
	(SELECT count(*) FROM gateway_commands c WHERE c.gateway_id = gateways.id AND c.failed_at IS NOT NULL)::int`

func scanGateway(row pgx.Row) (Gateway, error) {
	var g Gateway
	var seen int64
	if err := row.Scan(&g.ID, &g.Name, &g.Region, &g.Endpoint, &g.PublicKey, &g.Subnet,
		&g.Interface, &g.Destinations, &g.AutoConnect, &g.Status, &seen, &g.FailedCommands); err != nil {
		return g, err
	}
	if g.Destinations == nil {
		g.Destinations = []string{}
	}
	if seen > 0 {
		g.LastSeen = time.Unix(seen, 0)
	}
	return g, nil
}

// registerSQL re-registers a gateway by its identity token. Identity fields
// are deliberately NOT overwritten: changing name, region, endpoint, subnet,
// public key or declared destinations under the same token would strand
// connected clients, whose gateway commands were queued against the old
// values. Only mutable local settings and liveness are updated, and an admin
// 'offline' status is sticky. Changing destinations means deleting and
// re-registering the gateway with the bootstrap token.
const registerSQL = `
	INSERT INTO gateways (name, region, endpoint, public_key, subnet, interface, destinations, token_hash, status, last_seen)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'online',now())
	ON CONFLICT (token_hash) DO UPDATE SET
		interface = EXCLUDED.interface,
		status = CASE WHEN gateways.status = 'offline' THEN 'offline' ELSE 'online' END,
		last_seen = now()
	RETURNING ` + gatewayColumns

// bootstrapRebindSQL lets a bootstrap registration reclaim a gateway name
// after the identity token was lost. The gateway ID (and its queued commands)
// is preserved; only the identity token is rotated. Local settings interface
// and declared destinations follow the freshly presented bootstrap
// registration, but the identity fields (name/region/endpoint/subnet/public
// key) are untouched. Identity-token re-registration takes registerSQL
// instead and never overwrites destinations.
const bootstrapRebindSQL = `
	UPDATE gateways SET token_hash = $2, interface = $3, destinations = $4,
		rebind_allowed_until = NULL,
		status = CASE WHEN status = 'offline' THEN 'offline' ELSE 'online' END,
		last_seen = now()
	WHERE name = $1
	RETURNING ` + gatewayColumns

// heartbeatSQL never flips an administratively set offline status back online.
const heartbeatSQL = `
	UPDATE gateways SET
		status = CASE WHEN status = 'offline' THEN 'offline' ELSE 'online' END,
		last_seen = now()
	WHERE id = $1::uuid`

// purgeCommandsSQL keeps acknowledged commands for a short forensic window
// and never touches undelivered ones, which may still need operator review.
const purgeCommandsSQL = `
	DELETE FROM gateway_commands
	WHERE delivered_at IS NOT NULL
	  AND delivered_at < now() - ($1::int * interval '1 second')`

// ackSQL scopes command acknowledgement to the authenticated gateway.
const ackSQL = `
	UPDATE gateway_commands SET delivered_at = now()
	WHERE id = ANY($1::bigint[]) AND gateway_id = $2::uuid`

// rebindLookupSQL reads what decides whether a bootstrap registration may
// take over an existing gateway name: its stored public key, whether an admin
// armed a rebind and whether the gateway has gone silent.
const rebindLookupSQL = `
	SELECT token_hash, public_key,
	       COALESCE(rebind_allowed_until > now(), false),
	       (last_seen IS NULL OR last_seen < now() - make_interval(secs => $2))
	FROM gateways WHERE name = $1`

// armRebindSQL lets a bootstrap registration take over a gateway for a while.
const armRebindSQL = `
	UPDATE gateways SET rebind_allowed_until = now() + make_interval(secs => $2)
	WHERE id = $1::uuid`

// Register upserts a gateway by its token. The token itself is never stored.
//
// A bootstrap registration of a name that already belongs to another token is
// a rebind. The bootstrap token is one secret shared by the whole fleet, so a
// rebind is only honoured when the presented public key equals the stored one
// AND either an admin armed it (ArmRebind) or the gateway has been silent for
// staleAfter. Otherwise any holder of the bootstrap token (any gateway
// operator) could seize another gateway's command channel and ack-and-drop its
// peer_remove commands. Identity-token registrations never change stored
// identity fields.
func (s *GatewayStore) Register(ctx context.Context, token string, g Gateway, bootstrap bool, staleAfter time.Duration) (Gateway, error) {
	hash := hashGatewayToken(token)
	var owner, storedKey string
	var armed, stale bool
	err := s.db.QueryRow(ctx, rebindLookupSQL, g.Name, staleAfter.Seconds()).
		Scan(&owner, &storedKey, &armed, &stale)
	switch {
	case err == nil && owner != hash:
		if !bootstrap || storedKey != g.PublicKey || !(armed || stale) {
			return Gateway{}, ErrGatewayNameConflict
		}
		// The stored identity token was lost (for example after DB loss).
		// Rebind the name to the freshly minted token in place.
		return scanGateway(s.db.QueryRow(ctx, bootstrapRebindSQL,
			g.Name, hash, g.Interface, g.Destinations))
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return Gateway{}, err
	}
	return scanGateway(s.db.QueryRow(ctx, registerSQL,
		g.Name, g.Region, g.Endpoint, g.PublicKey, g.Subnet, g.Interface,
		g.Destinations, hash))
}

// ArmRebind allows a bootstrap-token registration to take over the gateway for
// the given duration (an admin decision after the agent lost its identity token).
func (s *GatewayStore) ArmRebind(ctx context.Context, id string, d time.Duration) error {
	tag, err := s.db.Exec(ctx, armRebindSQL, id, d.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrGatewayNotFound
	}
	return nil
}

// setAutoConnectSQL is admin-only and deliberately absent from the register
// upserts: an agent must never set or clear this flag by re-registering.
const setAutoConnectSQL = `UPDATE gateways SET auto_connect = $2 WHERE id = $1::uuid`

// SetAutoConnect turns automatic gateway selection on or off. This is an
// admin-only decision; agent registrations never write this column, so a
// re-registration cannot silently re-enable (or disable) it.
func (s *GatewayStore) SetAutoConnect(ctx context.Context, id string, enabled bool) error {
	tag, err := s.db.Exec(ctx, setAutoConnectSQL, id, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrGatewayNotFound
	}
	return nil
}

// VerifyToken resolves the bearer token presented by a gateway agent.
func (s *GatewayStore) VerifyToken(ctx context.Context, token string) (Gateway, error) {
	return scanGateway(s.db.QueryRow(ctx,
		`SELECT `+gatewayColumns+` FROM gateways WHERE token_hash = $1`, hashGatewayToken(token)))
}

func (s *GatewayStore) Heartbeat(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, heartbeatSQL, id)
	return err
}

func (s *GatewayStore) List(ctx context.Context) ([]Gateway, error) {
	rows, err := s.db.Query(ctx, `SELECT `+gatewayColumns+` FROM gateways ORDER BY region, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Gateway
	for rows.Next() {
		g, err := scanGateway(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Enqueue queues a command the gateway agent will pick up on its next poll.
func (s *GatewayStore) Enqueue(ctx context.Context, gatewayID, kind string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx,
		`INSERT INTO gateway_commands (gateway_id, kind, payload) VALUES ($1::uuid,$2,$3::jsonb)`,
		gatewayID, kind, string(b))
	return err
}

// commandsSQL lists a gateway's pending commands: not delivered and not
// dead-lettered.
const commandsSQL = `
	SELECT id, kind, payload FROM gateway_commands
	WHERE gateway_id = $1::uuid AND id > $2
	  AND delivered_at IS NULL AND failed_at IS NULL
	ORDER BY id LIMIT $3`

// Commands returns undelivered commands after the given cursor.
func (s *GatewayStore) Commands(ctx context.Context, gatewayID string, since int64, limit int) ([]GatewayCommand, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, commandsSQL, gatewayID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GatewayCommand
	for rows.Next() {
		var c GatewayCommand
		if err := rows.Scan(&c.ID, &c.Kind, &c.Payload); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Ack marks this gateway's commands as delivered. IDs belonging to other
// gateways are ignored rather than acknowledged.
func (s *GatewayStore) SubnetByID(ctx context.Context, id string) (string, error) {
	var subnet string
	err := s.db.QueryRow(ctx, `SELECT subnet FROM gateways WHERE id = $1::uuid`, id).Scan(&subnet)
	return subnet, err
}

func (s *GatewayStore) PurgeCommands(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.db.Exec(ctx, purgeCommandsSQL, int(olderThan.Seconds()))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *GatewayStore) Ack(ctx context.Context, gatewayID string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.db.Exec(ctx, ackSQL, ids, gatewayID)
	return err
}

// nackSQL dead-letters commands the agent gave up on. Scoped to the
// authenticated gateway like ackSQL; delivered and already failed commands are
// left alone.
const nackSQL = `
	UPDATE gateway_commands
	   SET failed_at = now(),
	       attempts = CASE WHEN $4::int > 0 THEN $4::int ELSE attempts + 1 END,
	       last_error = $3
	 WHERE id = ANY($1::bigint[]) AND gateway_id = $2::uuid
	   AND delivered_at IS NULL AND failed_at IS NULL`

// MaxNackAttempts bounds the attempt count an agent may report.
const MaxNackAttempts = 1000

// Nack marks commands as permanently failed (dead letter) so they leave the
// gateway's poll window instead of starving every later command. They stay in
// the table for operator review (Gateway.FailedCommands). attempts is how many
// times the agent tried to apply them; 0 (an older agent that does not report
// it) keeps the legacy "+1". Values outside 0..MaxNackAttempts are clamped.
func (s *GatewayStore) Nack(ctx context.Context, gatewayID string, ids []int64, reason string, attempts int) error {
	if len(ids) == 0 {
		return nil
	}
	if len(reason) > 500 {
		reason = reason[:500]
	}
	if attempts < 0 {
		attempts = 0
	}
	if attempts > MaxNackAttempts {
		attempts = MaxNackAttempts
	}
	_, err := s.db.Exec(ctx, nackSQL, ids, gatewayID, reason, attempts)
	return err
}

// FailedCommand is a dead-lettered gateway command as shown to admins. The raw
// payload is deliberately not exposed: only the target IP and the peer public
// key (when present) are extracted, never anything else the payload may carry.
type FailedCommand struct {
	ID        int64     `json:"id"`
	GatewayID string    `json:"gateway_id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	PublicKey string    `json:"public_key"`
	LastError string    `json:"last_error"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"created_at"`
	FailedAt  time.Time `json:"failed_at"`
}

// failedCommandsSQL pages dead letters newest first (keyset on id). Read-only.
const failedCommandsSQL = `
	SELECT id, gateway_id::text, kind,
	       COALESCE(payload->>'ip', payload->>'assigned_ip', ''),
	       COALESCE(payload->>'public_key', ''),
	       left(last_error, 500), attempts, created_at, failed_at
	FROM gateway_commands
	WHERE gateway_id = $1::uuid AND failed_at IS NOT NULL
	  AND ($2::bigint = 0 OR id < $2)
	ORDER BY id DESC LIMIT $3`

// FailedCommands lists a gateway's dead-lettered commands, newest first.
// before is an exclusive id cursor (0 = from the newest); limit is clamped to
// 1..200 (default 50).
func (s *GatewayStore) FailedCommands(ctx context.Context, gatewayID string, before int64, limit int) ([]FailedCommand, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.Query(ctx, failedCommandsSQL, gatewayID, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FailedCommand{}
	for rows.Next() {
		var c FailedCommand
		if err := rows.Scan(&c.ID, &c.GatewayID, &c.Kind, &c.Target, &c.PublicKey,
			&c.LastError, &c.Attempts, &c.CreatedAt, &c.FailedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// gatewayPeerCountSQL guards gateway deletion against abandoned peers.
const gatewayPeerCountSQL = `SELECT count(*) FROM peers WHERE gateway_id = $1::uuid`

// Delete removes a gateway, but refuses to do so while peers are still
// assigned to it: ON DELETE SET NULL would silently abandon those peers on
// the remote gateway with no cleanup command.
func (s *GatewayStore) Delete(ctx context.Context, id string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize with peer inserts: their gateway FK check takes KEY SHARE on
	// this row. After this lock, the count and delete cannot race a new peer.
	var lockedID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM gateways WHERE id = $1::uuid FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGatewayNotFound
		}
		return err
	}
	var peers int64
	if err := tx.QueryRow(ctx, gatewayPeerCountSQL, id).Scan(&peers); err != nil {
		return err
	}
	if peers > 0 {
		return ErrGatewayHasPeers
	}
	tag, err := tx.Exec(ctx, `DELETE FROM gateways WHERE id = $1::uuid`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrGatewayNotFound
	}
	return tx.Commit(ctx)
}

// PeerGateway returns the gateway a peer was provisioned on, plus its IP.
// Since a session may hold several peers sharing one client public key, use
// PolicyStore.PeersBySessionID when all of them must be cleaned up; this
// lookup is retained for callers that only need one row.
func (s *GatewayStore) PeerGateway(ctx context.Context, publicKey string) (gatewayID, ip string, err error) {
	err = s.db.QueryRow(ctx, `
		SELECT COALESCE(gateway_id::text,''), assigned_ip::text FROM peers
		WHERE public_key = $1 ORDER BY created_at, id LIMIT 1`,
		publicKey).Scan(&gatewayID, &ip)
	return
}

// Command payloads shared by the API and the gateway agent.
type PeerAddPayload struct {
	PeerID     string   `json:"peer_id,omitempty"`
	PublicKey  string   `json:"public_key"`
	AssignedIP string   `json:"assigned_ip"`
	AllowedIPs []string `json:"allowed_ips"`
}

type PeerRemovePayload struct {
	PeerID    string `json:"peer_id,omitempty"`
	PublicKey string `json:"public_key"`
}

// FirewallPayloadVersion marks the per-rule grants/denies firewall payload.
// An agent that predates it ignores unknown fields and finds no flat
// destinations, so it fails closed (drops everything for the client) instead
// of enforcing a merged, over-permissive policy; a current agent rejects a
// payload without this version.
const FirewallPayloadVersion = 2

// FirewallPayload is the firewall_apply / firewall_remove command body.
// PublicKey identifies the owner of IP: a removal for a key that no longer
// owns the address (the lease was recycled) is ignored by the firewall.
type FirewallPayload struct {
	IP        string         `json:"ip"`
	PublicKey string         `json:"public_key,omitempty"`
	Grants    []policy.Grant `json:"grants"`
	Denies    []policy.Grant `json:"denies"`
	Version   int            `json:"v"`
}

func EncodePayload(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ErrNoGateway is returned when no healthy gateway is eligible.
var ErrNoGateway = fmt.Errorf("no healthy gateway available")
