-- Gateway command queue hardening:
--  * a command that keeps failing is dead-lettered (failed_at) by the agent
--    instead of staying undelivered forever; 100 poison commands used to fill
--    the LIMIT-100 poll window and starve every later command, including the
--    peer_remove that revokes access;
--  * a bootstrap token may take over an existing gateway name only while an
--    admin has armed a rebind (rebind_allowed_until) or the gateway is stale.
ALTER TABLE gateway_commands ADD COLUMN IF NOT EXISTS attempts INT NOT NULL DEFAULT 0;
ALTER TABLE gateway_commands ADD COLUMN IF NOT EXISTS failed_at TIMESTAMPTZ;
ALTER TABLE gateway_commands ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE gateways ADD COLUMN IF NOT EXISTS rebind_allowed_until TIMESTAMPTZ;

DROP INDEX IF EXISTS idx_gateway_commands_pending;
CREATE INDEX IF NOT EXISTS idx_gateway_commands_pending
    ON gateway_commands(gateway_id, id) WHERE delivered_at IS NULL AND failed_at IS NULL;
