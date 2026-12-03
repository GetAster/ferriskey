ALTER TABLE jwt_keys
    ADD COLUMN rotated_at TIMESTAMP NULL,
    ADD COLUMN retire_at TIMESTAMP NULL,
    ADD COLUMN revoked_at TIMESTAMP NULL,
    ADD CONSTRAINT jwt_keys_rotation_has_retirement
        CHECK ((rotated_at IS NULL) = (retire_at IS NULL));

DROP INDEX IF EXISTS jwt_keys_realm_id_key;

-- Aster: IF NOT EXISTS, because Aster's 20261025000300 (applied first, and already
-- applied in production) created both indexes; 20261203120000 rebuilds the second
-- for upstream's columns.
CREATE INDEX IF NOT EXISTS jwt_keys_realm_id_idx ON jwt_keys (realm_id);

CREATE UNIQUE INDEX IF NOT EXISTS jwt_keys_one_active_per_realm
    ON jwt_keys (realm_id)
    WHERE rotated_at IS NULL AND revoked_at IS NULL;
