-- Destination-aware routing: a gateway declares the destination CIDRs it can
-- reach (BASTIO_GW_DESTINATIONS on the agent). This is independent of the lease
-- subnet. Kept as a separate migration from 0007 because 0007 may already be
-- applied in an existing deployment.

ALTER TABLE gateways ADD COLUMN IF NOT EXISTS destinations TEXT[] NOT NULL DEFAULT '{}';
