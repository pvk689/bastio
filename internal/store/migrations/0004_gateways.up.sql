CREATE TABLE gateways (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    region      TEXT NOT NULL DEFAULT 'default',
    endpoint    TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    subnet      TEXT NOT NULL,
    interface   TEXT NOT NULL DEFAULT 'wg0',
    token_hash  TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'offline',
    last_seen   TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE gateway_commands (
    id          BIGSERIAL PRIMARY KEY,
    gateway_id  UUID NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    payload     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_gateway_commands_pending
    ON gateway_commands(gateway_id, id) WHERE delivered_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_gateways_status ON gateways(status, last_seen);

ALTER TABLE peers ADD COLUMN IF NOT EXISTS gateway_id UUID REFERENCES gateways(id) ON DELETE SET NULL;
