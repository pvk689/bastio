-- IdP groups no longer exist: Google login creates users without groups and an
-- administrator assigns memberships. Existing groups keep their rules working,
-- so convert every IdP-sourced group into a local, admin-managed one instead of
-- deleting it or its memberships.
UPDATE "groups" SET source = 'local' WHERE source = 'idp';
