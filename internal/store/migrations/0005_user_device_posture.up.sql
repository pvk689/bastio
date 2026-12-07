-- Device posture is asserted by the IdP userinfo endpoint, never by client
-- headers. Persist it with the user so evaluation uses the trusted value.
ALTER TABLE users ADD COLUMN IF NOT EXISTS device_posture JSONB NOT NULL DEFAULT '{}'::jsonb;
