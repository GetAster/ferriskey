-- Aster's several-keys-per-realm model (20261025000300) moves onto upstream's
-- rotation columns (20261031181100). A retired key's retired_at and verify_until
-- become upstream's rotated_at and retire_at: it stays published and verifying
-- until retire_at, as before. The staged next key, which upstream does not have,
-- becomes `staged`: published in the JWKS ahead of promotion, never signing.
-- Key ids are unchanged, so tokens already issued keep verifying.
ALTER TABLE jwt_keys ADD COLUMN IF NOT EXISTS staged BOOLEAN NOT NULL DEFAULT false;

UPDATE jwt_keys
SET rotated_at = retired_at,
    retire_at = verify_until
WHERE state = 'retired' AND rotated_at IS NULL;

UPDATE jwt_keys SET staged = true WHERE state = 'next';

DROP INDEX IF EXISTS jwt_keys_one_active_per_realm;
DROP INDEX IF EXISTS jwt_keys_one_next_per_realm;

ALTER TABLE jwt_keys
    DROP CONSTRAINT IF EXISTS jwt_keys_verify_until_check,
    DROP CONSTRAINT IF EXISTS jwt_keys_retired_at_check,
    DROP CONSTRAINT IF EXISTS jwt_keys_state_check,
    DROP COLUMN IF EXISTS verify_until,
    DROP COLUMN IF EXISTS retired_at,
    DROP COLUMN IF EXISTS state,
    -- A staged key has never signed, so it cannot have been rotated out.
    ADD CONSTRAINT jwt_keys_staged_not_rotated CHECK (NOT staged OR rotated_at IS NULL);

CREATE UNIQUE INDEX jwt_keys_one_active_per_realm
    ON jwt_keys (realm_id)
    WHERE rotated_at IS NULL AND revoked_at IS NULL AND NOT staged;

CREATE UNIQUE INDEX jwt_keys_one_next_per_realm
    ON jwt_keys (realm_id)
    WHERE staged AND revoked_at IS NULL;
