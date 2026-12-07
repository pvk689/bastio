DROP INDEX IF EXISTS idx_gateway_commands_pending;
CREATE INDEX IF NOT EXISTS idx_gateway_commands_pending
    ON gateway_commands(gateway_id, id) WHERE delivered_at IS NULL;
ALTER TABLE gateways DROP COLUMN IF EXISTS rebind_allowed_until;
ALTER TABLE gateway_commands DROP COLUMN IF EXISTS last_error;
ALTER TABLE gateway_commands DROP COLUMN IF EXISTS failed_at;
ALTER TABLE gateway_commands DROP COLUMN IF EXISTS attempts;
