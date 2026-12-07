-- Earlier versions created peers without session_id and only kept a pointer in
-- sessions.peer_id. A second POST /sessions overwrote that pointer and left
-- the old peer unreachable by disconnect/reaper, leaking IP leases and
-- WireGuard peers. Backfill the link, remove rows no session can reach, and
-- enforce one peer per session at the database level.

UPDATE peers p
SET session_id = s.id
FROM sessions s
WHERE p.session_id IS NULL AND s.peer_id = p.id;

DELETE FROM peers p
WHERE p.session_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.peer_id = p.id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_peers_session_id
    ON peers(session_id) WHERE session_id IS NOT NULL;
