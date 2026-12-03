-- Aster: back to the shape Aster's 20261025000300 left (release 19). That
-- migration runs before this one, so its state column is here, and
-- 20261203120000's down migration has already set state from rotated_at and
-- staged: rotated keys are 'retired' with verify_until, staged keys 'next'.

-- Revoked keys must never verify again: delete them. Upstream archives them
-- in a jwt_keys_revoked table, which release 19 never had and which no up
-- migration removes, so a later re-upgrade would keep an unclassified table.
DELETE FROM jwt_keys WHERE revoked_at IS NOT NULL;

-- Retired keys stay in jwt_keys (upstream moves them out): release 19 still
-- publishes them and verifies the tokens they signed until verify_until.
-- Release 19's indexes, not upstream's single key per realm: a realm keeps
-- its active key beside a staged one.
DROP INDEX IF EXISTS jwt_keys_one_active_per_realm;
DROP INDEX IF EXISTS jwt_keys_one_next_per_realm;
CREATE INDEX IF NOT EXISTS jwt_keys_realm_id_idx ON jwt_keys (realm_id);
CREATE UNIQUE INDEX jwt_keys_one_active_per_realm
    ON jwt_keys (realm_id) WHERE state = 'active';
CREATE UNIQUE INDEX jwt_keys_one_next_per_realm
    ON jwt_keys (realm_id) WHERE state = 'next';

ALTER TABLE jwt_keys
    DROP CONSTRAINT IF EXISTS jwt_keys_rotation_has_retirement,
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS retire_at,
    DROP COLUMN IF EXISTS rotated_at;
