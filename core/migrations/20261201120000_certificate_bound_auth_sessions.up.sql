-- The SHA-256 thumbprint of the client's certificate an authorization request
-- binds its access token to (base64url, RFC 8705 `x5t#S256`). Set only for
-- clients listed in CERTIFICATE_BOUND_CLIENTS; the code exchange copies it
-- into the token's `cnf` claim, and nothing at the token endpoint can change it.
ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS certificate_thumbprint TEXT;
