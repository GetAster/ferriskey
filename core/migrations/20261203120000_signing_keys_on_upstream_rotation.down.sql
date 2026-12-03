-- Back to Aster's state column, as 20261025000300 left it. Revoked keys keep
-- revoked_at; 20261031181100's down migration archives them.
DROP INDEX IF EXISTS jwt_keys_one_next_per_realm;
DROP INDEX IF EXISTS jwt_keys_one_active_per_realm;

ALTER TABLE jwt_keys
    DROP CONSTRAINT IF EXISTS jwt_keys_staged_not_rotated,
    ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS retired_at TIMESTAMP NULL,
    ADD COLUMN IF NOT EXISTS verify_until TIMESTAMP NULL;

UPDATE jwt_keys
SET state = 'retired',
    retired_at = rotated_at,
    verify_until = retire_at
WHERE rotated_at IS NOT NULL;

UPDATE jwt_keys SET state = 'next' WHERE staged;

ALTER TABLE jwt_keys
    DROP COLUMN IF EXISTS staged,
    ADD CONSTRAINT jwt_keys_state_check
        CHECK (state IN ('next', 'active', 'retired')),
    ADD CONSTRAINT jwt_keys_retired_at_check
        CHECK ((state = 'retired') = (retired_at IS NOT NULL)),
    ADD CONSTRAINT jwt_keys_verify_until_check
        CHECK ((state = 'retired') = (verify_until IS NOT NULL));

-- 20261031181100's down migration rebuilds both on state alone; these stay
-- only when rolling back no further than here. A staged key (state 'next') is not
-- the active key, and a revoked staged key is no longer the next one, so
-- a realm that staged, revoked and staged again can still roll back.
CREATE UNIQUE INDEX jwt_keys_one_active_per_realm
    ON jwt_keys (realm_id)
    WHERE rotated_at IS NULL AND revoked_at IS NULL AND state <> 'next';
CREATE UNIQUE INDEX jwt_keys_one_next_per_realm
    ON jwt_keys (realm_id) WHERE state = 'next' AND revoked_at IS NULL;
