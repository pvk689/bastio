-- Peer lifecycle hardening:
--  * a WireGuard public key may belong to only one session per gateway. 0007
--    dropped the old UNIQUE(public_key); without a replacement a second
--    session (another user!) could register the same key, and rollback or
--    disconnect (which deleted rows BY KEY) wiped the first session's peer.
--  * fw_digest remembers the firewall policy last pushed to a peer so the
--    periodic reconcile only re-applies what actually changed.

-- Resolve legacy duplicates first (keep the oldest row of each key/gateway).
DELETE FROM peers p
USING peers q
WHERE p.public_key = q.public_key
  AND COALESCE(p.gateway_id, '00000000-0000-0000-0000-000000000000'::uuid)
    = COALESCE(q.gateway_id, '00000000-0000-0000-0000-000000000000'::uuid)
  AND (p.created_at, p.id) > (q.created_at, q.id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_peers_pubkey_gateway
    ON peers(public_key, COALESCE(gateway_id, '00000000-0000-0000-0000-000000000000'::uuid));

ALTER TABLE peers ADD COLUMN IF NOT EXISTS fw_digest TEXT NOT NULL DEFAULT '';
