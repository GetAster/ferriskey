//! Access tokens bound to a client's certificate (RFC 8705 `cnf.x5t#S256`).
//!
//! A listed client's authorization request carries the SHA-256 thumbprint of
//! the certificate its tokens will be presented with, and an exact resource.
//! Both are stored with the request; the code exchange copies them into the
//! access token, which is typed `at+jwt`, lives at most five minutes and
//! comes with no refresh token, so the binding cannot outlive it. Nothing at
//! the token endpoint can supply or change the thumbprint.

use std::collections::HashSet;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

/// The longest a certificate-bound access token lives, in seconds.
pub const MAX_LIFETIME_SECONDS: i64 = 300;

/// The JWT `typ` of a certificate-bound access token (RFC 9068).
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";

#[derive(Debug, Clone, Default)]
pub struct CertificateBoundClients(Arc<HashSet<(String, String)>>);

impl CertificateBoundClients {
    /// `realm/client_id` entries, comma-separated.
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut clients = HashSet::new();
        for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (realm, client_id) = entry
                .split_once('/')
                .filter(|(realm, client)| {
                    !realm.is_empty() && !client.is_empty() && !client.contains('/')
                })
                .ok_or_else(|| format!("`{entry}` is not realm/client_id"))?;
            clients.insert((realm.to_string(), client_id.to_string()));
        }
        Ok(Self(Arc::new(clients)))
    }

    pub fn contains(&self, realm: &str, client_id: &str) -> bool {
        self.0.contains(&(realm.to_string(), client_id.to_string()))
    }
}

/// A base64url SHA-256 digest without padding: 43 characters, 32 bytes.
pub fn is_thumbprint(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_clients_by_realm() {
        let clients = CertificateBoundClients::parse(" aster/portal-workspace , other/x ").unwrap();
        assert!(clients.contains("aster", "portal-workspace"));
        assert!(clients.contains("other", "x"));
        assert!(!clients.contains("other", "portal-workspace"));
        assert!(!CertificateBoundClients::default().contains("aster", "portal-workspace"));
        for bad in ["portal", "aster/", "/portal", "a/b/c"] {
            assert!(CertificateBoundClients::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_thumbprint_is_an_unpadded_base64url_sha256() {
        let digest = URL_SAFE_NO_PAD.encode([0xfbu8; 32]);
        assert!(is_thumbprint(&digest));
        assert!(!is_thumbprint(&format!("{digest}=")));
        assert!(!is_thumbprint(&URL_SAFE_NO_PAD.encode([7u8; 20])));
        assert!(digest.contains('-'));
        assert!(!is_thumbprint(&digest.replace('-', "+")));
        assert!(!is_thumbprint(""));
    }
}
