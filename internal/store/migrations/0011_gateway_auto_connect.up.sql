-- Gateway selection: a gateway is only used automatically when an admin
-- enables auto_connect. Agents never set this flag themselves, and
-- re-registration must not overwrite it.
ALTER TABLE gateways ADD COLUMN IF NOT EXISTS auto_connect BOOLEAN NOT NULL DEFAULT false;
