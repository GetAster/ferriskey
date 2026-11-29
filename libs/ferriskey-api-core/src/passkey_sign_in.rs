//! Clients allowed to run a passkey sign-in ceremony on their own web origin.
//!
//! Each entry names one realm, one client and one exact origin. Only that
//! origin may call the realm's `passkey-sign-in/start` and `/finish` routes
//! from a browser, only `start` requests for that client are accepted from it,
//! and only a challenge issued by `start` accepts an assertion made on it.
//! The origins are also published in `/.well-known/webauthn`, so browsers let
//! them use passkeys registered to this server's relying party.

use std::collections::BTreeSet;

use ferriskey_core::domain::client::entities::web_origin::Origin;

/// The routes a configured origin may call, relative to the realm path.
pub const START_ROUTE: &str = "passkey-sign-in/start";
pub const FINISH_ROUTE: &str = "passkey-sign-in/finish";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    realm: String,
    client_id: String,
    origin: Origin,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasskeySignInClients {
    entries: Vec<Entry>,
}

impl PasskeySignInClients {
    /// Parses `realm/client_id=https://origin` entries. An origin must be
    /// HTTPS (plain HTTP only for localhost, for tests), without a path,
    /// query, fragment or wildcard.
    pub fn parse(values: &[String]) -> Result<Self, String> {
        let mut entries = Vec::new();
        for value in values.iter().map(|v| v.trim()).filter(|v| !v.is_empty()) {
            let (client, origin) = value
                .split_once('=')
                .ok_or_else(|| format!("`{value}` is not realm/client_id=origin"))?;
            let (realm, client_id) = client
                .split_once('/')
                .ok_or_else(|| format!("`{value}` is not realm/client_id=origin"))?;
            if realm.is_empty() || client_id.is_empty() || client_id.contains('/') {
                return Err(format!("`{value}` is not realm/client_id=origin"));
            }
            let parsed = Origin::try_from(origin).map_err(|e| format!("`{value}`: {e}"))?;
            // Origin normalises a default port away; anything else that
            // changed (a path, a trailing slash) means this was not an origin.
            if parsed.as_str() != origin.trim_end_matches(":443") {
                return Err(format!("`{value}`: `{origin}` is not a bare origin"));
            }
            let localhost = parsed.as_str().starts_with("http://localhost")
                || parsed.as_str().starts_with("http://127.0.0.1");
            if !parsed.as_str().starts_with("https://") && !localhost {
                return Err(format!("`{value}`: the origin must use https"));
            }
            if entries
                .iter()
                .any(|e: &Entry| e.realm == realm && e.client_id == client_id)
            {
                return Err(format!("`{realm}/{client_id}` is listed twice"));
            }
            entries.push(Entry {
                realm: realm.to_string(),
                client_id: client_id.to_string(),
                origin: parsed,
            });
        }
        Ok(Self { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The origin `client_id` of `realm` signs in on, if it has one.
    pub fn origin_for(&self, realm: &str, client_id: &str) -> Option<&Origin> {
        self.entries
            .iter()
            .find(|e| e.realm == realm && e.client_id == client_id)
            .map(|e| &e.origin)
    }

    /// Whether `origin` is configured for some client of `realm`.
    pub fn allows(&self, realm: &str, origin: &Origin) -> bool {
        self.entries
            .iter()
            .any(|e| e.realm == realm && &e.origin == origin)
    }

    /// Every configured origin once, for `/.well-known/webauthn`.
    pub fn origins(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| e.origin.as_str().to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// The realm named by a passkey sign-in route, or `None` for any other path.
pub fn realm_of_route<'a>(root_path: &str, path: &'a str) -> Option<&'a str> {
    let rest = path.strip_prefix(root_path)?.strip_prefix("/realms/")?;
    let (realm, route) = rest.split_once('/')?;
    (!realm.is_empty() && (route == START_ROUTE || route == FINISH_ROUTE)).then_some(realm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(values: &[&str]) -> Result<PasskeySignInClients, String> {
        PasskeySignInClients::parse(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn reads_one_origin_per_client() {
        let clients = parse(&["aster/portal-desktop-edge=https://desktop.getaster.now"]).unwrap();
        assert_eq!(
            clients
                .origin_for("aster", "portal-desktop-edge")
                .map(|o| o.as_str()),
            Some("https://desktop.getaster.now")
        );
        assert!(clients.origin_for("aster", "other").is_none());
        assert!(
            clients
                .origin_for("master", "portal-desktop-edge")
                .is_none()
        );
        assert_eq!(clients.origins(), vec!["https://desktop.getaster.now"]);
    }

    #[test]
    fn nothing_configured_is_empty() {
        assert!(parse(&[]).unwrap().is_empty());
        assert!(parse(&[""]).unwrap().is_empty());
    }

    #[test]
    fn refuses_anything_but_a_bare_https_origin() {
        for bad in [
            "aster/portal=https://desktop.getaster.now/",
            "aster/portal=https://desktop.getaster.now/app",
            "aster/portal=http://desktop.getaster.now",
            "aster/portal=https://*.getaster.now",
            "aster/portal=desktop.getaster.now",
            "portal=https://desktop.getaster.now",
            "aster/=https://desktop.getaster.now",
            "aster/portal",
        ] {
            assert!(parse(&[bad]).is_err(), "{bad} was accepted");
        }
        assert!(parse(&["aster/portal=http://localhost:5173"]).is_ok());
    }

    #[test]
    fn refuses_a_client_listed_twice() {
        assert!(
            parse(&[
                "aster/portal=https://desktop.getaster.now",
                "aster/portal=https://other.example",
            ])
            .is_err()
        );
    }

    #[test]
    fn finds_the_realm_only_on_the_two_routes() {
        assert_eq!(
            realm_of_route("/api", "/api/realms/aster/passkey-sign-in/start"),
            Some("aster")
        );
        assert_eq!(
            realm_of_route("/api", "/api/realms/aster/passkey-sign-in/finish"),
            Some("aster")
        );
        for other in [
            "/api/realms/aster/login-actions/passkey-authenticate",
            "/api/realms/aster/passkey-sign-in/start/x",
            "/api/realms/aster/protocol/openid-connect/token",
            "/realms/aster/passkey-sign-in/start",
            "/api/realms//passkey-sign-in/start",
        ] {
            assert_eq!(realm_of_route("/api", other), None, "{other}");
        }
    }
}
