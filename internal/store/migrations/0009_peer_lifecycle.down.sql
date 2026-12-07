DROP INDEX IF EXISTS idx_peers_pubkey_gateway;
ALTER TABLE peers DROP COLUMN IF EXISTS fw_digest;
