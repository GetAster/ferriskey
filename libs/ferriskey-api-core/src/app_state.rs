use std::sync::Arc;

use ferriskey_core::ApplicationService;
use ferriskey_core::domain::common::rate_limit::{
    CLIENT_AUTH_FAILURES_PER_MINUTE, ClientAuthThrottle,
};

use crate::admission::Admission;
use crate::args::Args;
use crate::auth::AdminAdmission;
use crate::cors::{RealmOriginCache, WEB_ORIGIN_CACHE_TTL};
use crate::passkey_sign_in::PasskeySignInClients;
use ferriskey_core::domain::authentication::certificate_binding::CertificateBoundClients;

#[derive(Clone)]
pub struct AppState {
    pub args: Arc<Args>,
    pub admin_admission: Option<AdminAdmission>,
    pub service: ApplicationService,
    pub web_origin_cache: Arc<RealmOriginCache>,
    pub client_auth_throttle: Arc<ClientAuthThrottle>,
    pub client_credentials_admission: Admission,
    /// Parsed from `PASSKEY_SIGN_IN_CLIENTS`. The router refuses to build when
    /// that setting is invalid, so the empty fallback here is never served.
    pub passkey_sign_in: Arc<PasskeySignInClients>,
    /// Parsed from `CERTIFICATE_BOUND_CLIENTS`; the router refuses to build
    /// when that setting is invalid.
    pub certificate_bound: CertificateBoundClients,
}

impl AppState {
    pub fn new(args: Arc<Args>, service: ApplicationService) -> Self {
        let client_credentials_admission = Admission::sized(args.server.token_max_in_flight);
        let passkey_sign_in = Arc::new(
            PasskeySignInClients::parse(&args.server.passkey_sign_in_clients).unwrap_or_default(),
        );
        let certificate_bound =
            CertificateBoundClients::parse(&args.server.certificate_bound_clients.join(","))
                .unwrap_or_default();
        Self {
            args,
            admin_admission: None,
            service,
            web_origin_cache: Arc::new(RealmOriginCache::new(WEB_ORIGIN_CACHE_TTL)),
            client_auth_throttle: Arc::new(ClientAuthThrottle::per_minute(
                CLIENT_AUTH_FAILURES_PER_MINUTE,
            )),
            client_credentials_admission,
            passkey_sign_in,
            certificate_bound,
        }
    }

    /// Whether `client_id` of `realm` gets certificate-bound access tokens.
    pub fn is_certificate_bound(&self, realm: &str, client_id: &str) -> bool {
        self.certificate_bound.contains(realm, client_id)
    }
}
