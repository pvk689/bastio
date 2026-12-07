ALTER TABLE peers DROP COLUMN IF EXISTS gateway_id;
DROP INDEX IF EXISTS idx_gateways_status;
DROP INDEX IF EXISTS idx_gateway_commands_pending;
DROP TABLE IF EXISTS gateway_commands;
DROP TABLE IF EXISTS gateways;
