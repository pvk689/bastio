-- Restore the pre-multi-gateway layout. This only succeeds if no session owns
-- more than one peer or shares a public key; delete the extra profiles first
-- (disconnect/revoke their sessions) before rolling back.

DROP INDEX IF EXISTS idx_peers_session_gateway;

CREATE UNIQUE INDEX IF NOT EXISTS idx_peers_session_id
    ON peers(session_id) WHERE session_id IS NOT NULL;

ALTER TABLE peers ADD CONSTRAINT peers_public_key_key UNIQUE (public_key);
