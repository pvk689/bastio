-- Destination-aware profiles need one WireGuard peer per (session, gateway).
-- All profiles of a session share the client's public key, so the old unique
-- constraint on peers.public_key must go; the per-session index from 0006
-- must likewise be replaced by a per-(session, gateway) index. COALESCE maps
-- the embedded gateway (NULL gateway_id) onto the zero UUID so PostgreSQL
-- treats NULLs as a real key instead of exempting them from uniqueness.

DROP INDEX IF EXISTS idx_peers_session_id;

ALTER TABLE peers DROP CONSTRAINT IF EXISTS peers_public_key_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_peers_session_gateway
    ON peers(session_id, COALESCE(gateway_id, '00000000-0000-0000-0000-000000000000'::uuid))
    WHERE session_id IS NOT NULL;
