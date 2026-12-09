-- The previous source of a group cannot be recovered: before this migration
-- every group was either already local or was an IdP group that the old login
-- path synchronized. Leaving them local is the safe direction (admins can edit
-- them; nothing becomes writable that was read-only by accident).
SELECT 1;
