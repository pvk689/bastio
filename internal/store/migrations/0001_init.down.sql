DROP INDEX IF EXISTS idx_rules_priority;
DROP INDEX IF EXISTS idx_audit_created;
DROP INDEX IF EXISTS idx_sessions_expires;
DROP INDEX IF EXISTS idx_sessions_user;
DROP INDEX IF EXISTS idx_user_groups_group;

DROP TABLE IF EXISTS audit_events;
ALTER TABLE peers DROP CONSTRAINT IF EXISTS peers_session_fk;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS peers;
DROP TABLE IF EXISTS rules;
DROP TABLE IF EXISTS user_groups;
DROP TABLE IF EXISTS "groups";
DROP TABLE IF EXISTS users;
DROP TYPE IF EXISTS rule_effect;
DROP TYPE IF EXISTS user_status;
