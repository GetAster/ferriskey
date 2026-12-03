use ferriskey_domain::authentication::evidence::{AuthenticationEvidence, AuthenticationProof};
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ferriskey_compass::{
    entities::{FlowStatus, FlowStepName},
    recorder::FlowRecorder,
    value_objects::StepOutcome,
};
use rand::RngExt;
use sha2::{Digest, Sha256};
use tracing::{error, info, instrument, warn};
use uuid::Uuid;

use crate::domain::abyss::identity_provider::broker::{
    BrokerAuthSessionRepository, BrokerCallbackInput, BrokerCallbackOutput, BrokerLoginInput,
    BrokerLoginOutput, BrokerService, BrokeredUserInfo, CreateBrokerAuthSessionRequest,
    CreateIdentityProviderLinkRequest, IdentityProviderLink, IdentityProviderLinkRepository,
    OAuthClient, OAuthProviderConfig, OAuthTokenResponse, ProviderLinkIntent,
};
use crate::domain::abyss::identity_provider::{IdentityProvider, IdentityProviderRepository};
use crate::domain::authentication::assurance::{AuthenticationFactor, VerifiedFactor};
use crate::domain::authentication::entities::{
    AuthProtocol, AuthSession, AuthSessionParams, AuthenticationError,
};
use crate::domain::authentication::ports::{
    AdmitLoginInput, AuthSessionRepository, LoginAdmission, LoginAdmissionPort,
};
use crate::domain::authentication::value_objects::CodeChallengeMethod;
use crate::domain::client::ports::{ClientRepository, RedirectUriRepository};
use crate::domain::client::redirect_uri_matching::redirect_uri_matches_any;
use crate::domain::common::entities::app_errors::CoreError;
use crate::domain::realm::entities::{RealmScope, Scoped, UnscopedOption};
use crate::domain::realm::ports::RealmRepository;
use crate::domain::user::entities::{RequiredAction, User};
use crate::domain::user::ports::UserRepository;
use crate::domain::user::value_objects::{CreateUserRequest, EmailReconciliation};

const MICROSOFT_TENANT_ISSUER: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";

const ID_TOKEN_ALGORITHMS: &[jsonwebtoken::Algorithm] = &[
    jsonwebtoken::Algorithm::RS256,
    jsonwebtoken::Algorithm::RS384,
    jsonwebtoken::Algorithm::RS512,
    jsonwebtoken::Algorithm::PS256,
    jsonwebtoken::Algorithm::PS384,
    jsonwebtoken::Algorithm::PS512,
    jsonwebtoken::Algorithm::ES256,
    jsonwebtoken::Algorithm::ES384,
];

/// Implementation of the BrokerService trait
#[derive(Clone, Debug)]
pub struct BrokerServiceImpl<RR, IR, BR, LR, CR, RUR, UR, ASR, OC, ADM>
where
    RR: RealmRepository,
    IR: IdentityProviderRepository,
    BR: BrokerAuthSessionRepository,
    LR: IdentityProviderLinkRepository,
    CR: ClientRepository,
    RUR: RedirectUriRepository,
    UR: UserRepository,
    ASR: AuthSessionRepository,
    OC: OAuthClient,
    ADM: LoginAdmissionPort,
{
    realm_repository: Arc<RR>,
    identity_provider_repository: Arc<IR>,
    broker_session_repository: Arc<BR>,
    link_repository: Arc<LR>,
    client_repository: Arc<CR>,
    redirect_uri_repository: Arc<RUR>,
    user_repository: Arc<UR>,
    auth_session_repository: Arc<ASR>,
    oauth_client: Arc<OC>,
    admission: Arc<ADM>,
    flow_recorder: FlowRecorder,
    email_domains: ferriskey_domain::common::email_domains::EmailDomainPolicy,
}

fn evaluate_redirect_uri(allowed: &[String], redirect_uri: &str) -> Result<(), CoreError> {
    if allowed.is_empty() {
        return Err(CoreError::RedirectUriNotFound);
    }

    if redirect_uri_matches_any(allowed.iter().map(String::as_str), redirect_uri) {
        Ok(())
    } else {
        Err(CoreError::InvalidRedirectUri)
    }
}

impl<RR, IR, BR, LR, CR, RUR, UR, ASR, OC, ADM>
    BrokerServiceImpl<RR, IR, BR, LR, CR, RUR, UR, ASR, OC, ADM>
where
    RR: RealmRepository,
    IR: IdentityProviderRepository,
    BR: BrokerAuthSessionRepository,
    LR: IdentityProviderLinkRepository,
    CR: ClientRepository,
    RUR: RedirectUriRepository,
    UR: UserRepository,
    ASR: AuthSessionRepository,
    OC: OAuthClient,
    ADM: LoginAdmissionPort,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        realm_repository: Arc<RR>,
        identity_provider_repository: Arc<IR>,
        broker_session_repository: Arc<BR>,
        link_repository: Arc<LR>,
        client_repository: Arc<CR>,
        redirect_uri_repository: Arc<RUR>,
        user_repository: Arc<UR>,
        auth_session_repository: Arc<ASR>,
        oauth_client: Arc<OC>,
        admission: Arc<ADM>,
        flow_recorder: FlowRecorder,
    ) -> Self {
        Self {
            realm_repository,
            identity_provider_repository,
            broker_session_repository,
            link_repository,
            client_repository,
            redirect_uri_repository,
            user_repository,
            auth_session_repository,
            oauth_client,
            admission,
            flow_recorder,
            email_domains: Default::default(),
        }
    }

    #[must_use]
    pub fn with_email_domains(
        mut self,
        email_domains: ferriskey_domain::common::email_domains::EmailDomainPolicy,
    ) -> Self {
        self.email_domains = email_domains;
        self
    }

    /// Generates a cryptographically secure random string
    fn generate_random_string(length: usize) -> String {
        let mut bytes = vec![0u8; length];
        rand::rng().fill(&mut bytes[..]);
        URL_SAFE_NO_PAD.encode(&bytes)
    }

    /// Generates a PKCE code verifier
    fn generate_pkce_verifier() -> String {
        Self::generate_random_string(32)
    }

    /// Generates a PKCE code challenge from a verifier
    fn generate_pkce_challenge(verifier: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let result = hasher.finalize();
        URL_SAFE_NO_PAD.encode(result)
    }

    /// Validates that the redirect URI is allowed for the client
    async fn validate_redirect_uri(
        &self,
        client_id: Uuid,
        redirect_uri: &str,
    ) -> Result<(), CoreError> {
        let redirect_uris = self
            .redirect_uri_repository
            .get_enabled_by_client_id(client_id)
            .await?;

        let values = redirect_uris
            .into_iter()
            .map(|uri| uri.value)
            .collect::<Vec<_>>();

        if let Err(error) = evaluate_redirect_uri(&values, redirect_uri) {
            warn!(
                %client_id,
                redirect_uri = %redirect_uri,
                error = %error,
                "Broker redirect URI validation failed"
            );
            return Err(error);
        }

        Ok(())
    }

    /// Builds the OAuth2 authorization URL for the IdP
    fn build_authorization_url(
        &self,
        config: &OAuthProviderConfig,
        callback_url: &str,
        broker_state: &str,
        code_challenge: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        let scopes = config.scopes.join(" ");

        let mut url = format!(
            "{}?client_id={}&redirect_uri={}&response_type=code&state={}",
            config.authorization_url,
            urlencoding::encode(&config.client_id),
            urlencoding::encode(callback_url),
            urlencoding::encode(broker_state),
        );

        if config.apple.is_some() {
            url.push_str("&response_mode=form_post");
        }

        // Add scopes
        if !scopes.is_empty() {
            url.push_str(&format!("&scope={}", urlencoding::encode(&scopes)));
        }

        // Add PKCE challenge if enabled
        if let Some(challenge) = code_challenge {
            url.push_str(&format!(
                "&code_challenge={}&code_challenge_method=S256",
                urlencoding::encode(challenge)
            ));
        }

        // Add nonce for OIDC
        if let Some(n) = nonce {
            url.push_str(&format!("&nonce={}", urlencoding::encode(n)));
        }

        url
    }

    /// Finds or creates a user based on the brokered user info
    async fn find_or_create_user(
        &self,
        scope: &RealmScope,
        idp: &Scoped<IdentityProvider>,
        user_info: &BrokeredUserInfo,
        access_token: Option<&str>,
    ) -> Result<(Option<User>, bool, Option<ProviderLinkIntent>), CoreError> {
        let realm_id = scope.id();
        let log_branch = |branch: &str| {
            info!(provider = %idp.get().alias, branch,
                "broker identity resolution");
        };

        // 1. Check if user is already linked to this IdP
        if let Some(link) = self
            .link_repository
            .get_by_provider_and_external_id(idp, &user_info.subject)
            .await?
        {
            // get_by_id returns Result<User>, not Result<Option<User>>
            // If user doesn't exist, it returns an error
            let scoped_user = self
                .user_repository
                .get_by_id(link.user_id)
                .await
                .map_err(|_| CoreError::UserNotFound)?
                .in_realm(scope)?;

            // Update token if store_token is enabled
            if idp.get().store_token
                && let Some(token) = access_token
            {
                self.link_repository
                    .update_token(idp, link.id, Some(token.to_string()))
                    .await?;
            }

            let user = reconcile_linked_user_email(
                self.user_repository.as_ref(),
                idp,
                scoped_user,
                user_info,
            )
            .await?;

            log_branch("linked");
            return Ok((Some(user), false, None));
        }

        if let Some(email) = &user_info.email
            && let Some(user) = self.user_repository.get_by_email(email, realm_id).await?
            && may_link_by_email(
                idp.get().trust_email,
                user_info.email_verified,
                user.email_verified,
            )
        {
            self.create_idp_link(&user, idp, user_info, access_token)
                .await?;
            log_branch("auto_link_by_email");
            return Ok((Some(user), false, None));
        }

        if idp.get().link_only {
            return Err(CoreError::LinkOnlyUserNotFound);
        }
        if let Some(email) = &user_info.email
            && let Some(user) = self.user_repository.get_by_email(email, realm_id).await?
        {
            if !user.enabled || user.is_locked(Utc::now()) {
                return Err(CoreError::UserDisabled);
            }
            let intent = ProviderLinkIntent {
                user_id: user.id,
                registration_username: None,
                provider_id: idp.get().id.into(),
                provider_name: idp.get().alias.clone(),
                external_id: user_info.subject.clone(),
                email: user.email.clone().ok_or(CoreError::InvalidRequest)?,
                given_name: user_info.given_name.clone(),
                family_name: user_info.family_name.clone(),
                remember_me: false,
            };
            log_branch("pending_connection");
            return Ok((Some(user), false, Some(intent)));
        }

        // Untrusted contact data must never reserve an account for someone else's
        // later email sign-in. Store only a purpose-bound proof intent until the
        // requester proves this address in the initiating browser.
        let username = user_info.get_username(&idp.get().alias);
        let email = user_info
            .email
            .as_ref()
            .filter(|email| !email.trim().is_empty())
            .ok_or(CoreError::InvalidRequest)?;
        // Only a new account is refused: an existing one was linked above.
        if let Some(domain) = self
            .email_domains
            .refused_domain(&crate::domain::authentication::services::normalize_login_email(email))
        {
            warn!(%domain, "Refused a provider sign-up with a throwaway email domain");
            log_branch("refused_email_domain");
            return Err(CoreError::DisposableEmailDomain);
        }
        if !(idp.get().trust_email && user_info.email_verified == Some(true)) {
            let intent = ProviderLinkIntent {
                user_id: crate::domain::common::generate_uuid_v7(),
                registration_username: Some(username),
                provider_id: idp.get().id.into(),
                provider_name: idp.get().alias.clone(),
                external_id: user_info.subject.clone(),
                email: crate::domain::authentication::services::normalize_login_email(email),
                given_name: user_info.given_name.clone(),
                family_name: user_info.family_name.clone(),
                remember_me: false,
            };
            log_branch("pending_registration");
            return Ok((None, false, Some(intent)));
        }

        // 4. Create a user only when the provider established trusted email ownership.

        let user = self
            .user_repository
            .create_user(CreateUserRequest {
                id: None,
                realm_id,
                client_id: None,
                username,
                firstname: user_info.given_name.clone(),
                lastname: user_info.family_name.clone(),
                email: user_info.email.clone(),
                email_verified: user_info.email_verified.unwrap_or(false) && idp.get().trust_email,
                enabled: true,
            })
            .await?;
        // Recorded as soon as the account exists: the link below is a separate
        // write, and an account left behind by a failed link is still one.
        self.admission.record_account_created(&user).await;

        // 5. Create IdP link
        self.create_idp_link(&user, idp, user_info, access_token)
            .await?;

        log_branch("new_user");
        Ok((Some(user), true, None))
    }

    /// Creates a link between a user and an identity provider
    async fn create_idp_link(
        &self,
        user: &User,
        idp: &Scoped<IdentityProvider>,
        user_info: &BrokeredUserInfo,
        access_token: Option<&str>,
    ) -> Result<IdentityProviderLink, CoreError> {
        let token = if idp.get().store_token {
            access_token.map(|t| t.to_string())
        } else {
            None
        };

        let request = CreateIdentityProviderLinkRequest {
            user_id: user.id,
            identity_provider_id: idp.get().id.into(),
            identity_provider_user_id: user_info.subject.clone(),
            identity_provider_username: user_info
                .preferred_username
                .clone()
                .or_else(|| user_info.email.clone())
                .unwrap_or_else(|| user_info.subject.clone()),
            token,
        };

        self.link_repository.create(request).await
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        config: &OAuthProviderConfig,
        expected_nonce: Option<&str>,
    ) -> Result<serde_json::Value, CoreError> {
        let jwks_url = config
            .jwks_url
            .as_deref()
            .ok_or(CoreError::InvalidIdToken)?;
        let issuer = config.issuer.as_deref().ok_or(CoreError::InvalidIdToken)?;

        let jwks = self.oauth_client.fetch_jwks(jwks_url).await?;

        verify_id_token_against_jwks(id_token, &jwks, issuer, &config.client_id, expected_nonce)
    }
}

fn verify_id_token_against_jwks(
    id_token: &str,
    jwks: &serde_json::Value,
    issuer: &str,
    audience: &str,
    expected_nonce: Option<&str>,
) -> Result<serde_json::Value, CoreError> {
    let header = jsonwebtoken::decode_header(id_token).map_err(|e| {
        warn!("id_token header is not decodable: {e}");
        CoreError::InvalidIdToken
    })?;

    let jwk_set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(jwks.clone()).map_err(|e| {
        warn!("JWKS document is not a valid key set: {e}");
        CoreError::InvalidIdToken
    })?;

    if !ID_TOKEN_ALGORITHMS.contains(&header.alg) {
        warn!(
            "id_token declares algorithm {:?}, which is not accepted",
            header.alg
        );
        return Err(CoreError::InvalidIdToken);
    }

    let key_index = match header.kid.as_deref() {
        Some(kid) => jwk_set
            .keys
            .iter()
            .position(|key| key.common.key_id.as_deref() == Some(kid)),
        None => (!jwk_set.keys.is_empty()).then_some(0),
    }
    .ok_or_else(|| {
        warn!("no JWKS key matches the id_token header");
        CoreError::InvalidIdToken
    })?;

    let jwk = &jwk_set.keys[key_index];
    if let Some(key_alg) = jwk.common.key_algorithm
        && key_alg.to_string() != format!("{:?}", header.alg)
    {
        warn!("id_token algorithm does not match the JWKS key it selected");
        return Err(CoreError::InvalidIdToken);
    }

    let key = jsonwebtoken::DecodingKey::from_jwk(jwk).map_err(|e| {
        warn!("JWKS key is unusable: {e}");
        CoreError::InvalidIdToken
    })?;

    let mut validation = jsonwebtoken::Validation::new(header.alg);
    if issuer == MICROSOFT_TENANT_ISSUER {
        // Verify the signature first, then bind the signed tenant to both the
        // configured issuer and the selected key's Microsoft issuer scope.
        validation.iss = None;
    } else {
        validation.set_issuer(&[issuer]);
    }
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_exp = true;

    let data =
        jsonwebtoken::decode::<serde_json::Value>(id_token, &key, &validation).map_err(|e| {
            warn!("id_token verification failed: {e}");
            CoreError::InvalidIdToken
        })?;

    let claims = data.claims;
    if issuer == MICROSOFT_TENANT_ISSUER {
        let tenant = microsoft_tenant(&claims)?;
        let expected_issuer = MICROSOFT_TENANT_ISSUER.replace("{tenantid}", tenant);
        let key_issuer = jwks["keys"][key_index]["issuer"]
            .as_str()
            .ok_or(CoreError::InvalidIdToken)?;
        let expected_key_issuer = if key_issuer == MICROSOFT_TENANT_ISSUER {
            expected_issuer.as_str()
        } else {
            key_issuer
        };
        if claims["iss"].as_str() != Some(expected_issuer.as_str())
            || expected_key_issuer != expected_issuer
        {
            return Err(CoreError::InvalidIdToken);
        }
    }

    if let Some(azp) = claims.get("azp")
        && azp.as_str() != Some(audience)
    {
        warn!("id_token was issued to another authorized party");
        return Err(CoreError::InvalidIdToken);
    }

    if let Some(expected) = expected_nonce {
        let presented = claims["nonce"].as_str();
        if presented != Some(expected) {
            warn!("id_token nonce does not match the one sent to the provider");
            return Err(CoreError::InvalidIdToken);
        }
    }

    Ok(claims)
}

fn verified_provider_user_info(
    mut claims: serde_json::Value,
    config: &OAuthProviderConfig,
) -> Result<BrokeredUserInfo, CoreError> {
    if config.apple.is_some() {
        // Interpret Apple string booleans only after token verification.
        if let Some(value) = claims["email_verified"].as_str() {
            claims["email_verified"] = match value {
                "true" => serde_json::Value::Bool(true),
                "false" => serde_json::Value::Bool(false),
                _ => return Err(CoreError::InvalidIdToken),
            };
        }
    }
    user_info_for_provider(claims, config.issuer.as_deref())
}

fn pending_connection_session(
    mut original: AuthSession,
    user_id: Uuid,
    deadline: DateTime<Utc>,
) -> Result<AuthSession, CoreError> {
    if original.expires_at <= Utc::now()
        || original.authenticated
        || original.code.is_some()
        || original.user_id.is_some_and(|id| id != user_id)
    {
        warn!(
            reason = "pending_connection_session_unusable",
            expired = original.expires_at <= Utc::now(),
            authenticated = original.authenticated,
            code_issued = original.code.is_some(),
            different_user = original.user_id.is_some_and(|id| id != user_id),
            "refusing broker callback"
        );
        return Err(CoreError::InvalidSession);
    }
    original.id = crate::domain::common::generate_uuid_v7();
    original.created_at = Utc::now();
    original.expires_at = original.expires_at.min(deadline);
    original.user_id = None;
    original.code = None;
    original.authenticated = false;
    original.user_session_id = None;
    original.auth_evidence = None;
    original.consent_token_hash = None;
    original.webauthn_challenge = None;
    original.webauthn_challenge_issued_at = None;
    original.verified_factors.clear();
    // Preserve every request requirement and preference; no authentication
    // evidence from the old transaction may authorize the pending connection.
    Ok(original)
}

// Require one canonical representation, not UUID URNs, braces or compact hex.
fn microsoft_tenant(claims: &serde_json::Value) -> Result<&str, CoreError> {
    let tenant = claims["tid"].as_str().ok_or(CoreError::InvalidIdToken)?;
    let parsed = Uuid::parse_str(tenant).map_err(|_| CoreError::InvalidIdToken)?;
    if parsed.to_string() != tenant {
        return Err(CoreError::InvalidIdToken);
    }
    Ok(tenant)
}

fn user_info_for_provider(
    claims: serde_json::Value,
    issuer: Option<&str>,
) -> Result<BrokeredUserInfo, CoreError> {
    let tenant = if issuer == Some(MICROSOFT_TENANT_ISSUER) {
        Some(microsoft_tenant(&claims)?.to_owned())
    } else {
        None
    };
    let mut info = user_info_from_claims(claims)?;
    if let Some(tenant) = tenant {
        // A fixed-width canonical tenant plus an encoded subject is unambiguous.
        // The provider ID remains the outer namespace in the link repository.
        info.subject = format!(
            "{tenant}:{}",
            URL_SAFE_NO_PAD.encode(info.subject.as_bytes())
        );
    }
    Ok(info)
}

fn user_info_from_claims(claims: serde_json::Value) -> Result<BrokeredUserInfo, CoreError> {
    Ok(BrokeredUserInfo {
        subject: claims["sub"]
            .as_str()
            .ok_or(CoreError::InvalidIdToken)?
            .to_string(),
        email: claims["email"].as_str().map(|s| s.to_string()),
        email_verified: claims["email_verified"].as_bool(),
        name: claims["name"].as_str().map(|s| s.to_string()),
        given_name: claims["given_name"].as_str().map(|s| s.to_string()),
        family_name: claims["family_name"].as_str().map(|s| s.to_string()),
        preferred_username: claims["preferred_username"].as_str().map(|s| s.to_string()),
        picture: claims["picture"].as_str().map(|s| s.to_string()),
    })
}

fn session_continues_login(
    session: &AuthSession,
    client_id: Uuid,
    input: &BrokerLoginInput,
    now: DateTime<Utc>,
) -> bool {
    let state_of = |state: &Option<String>| state.clone().filter(|state| !state.is_empty());

    session.client_id == client_id
        && session.redirect_uri == input.redirect_uri
        && state_of(&session.state) == state_of(&input.state)
        && session.code.is_none()
        && session.expires_at > now
}

fn broker_session_expiry(resumed: Option<&AuthSession>, now: DateTime<Utc>) -> DateTime<Utc> {
    let own = now + chrono::Duration::minutes(10);

    resumed.map_or(own, |session| session.expires_at.min(own))
}

async fn resumable_session<ASR>(
    sessions: &ASR,
    scope: &RealmScope,
    client_id: Uuid,
    input: &BrokerLoginInput,
) -> Result<Option<AuthSession>, CoreError>
where
    ASR: AuthSessionRepository,
{
    let Some(session_id) = input.cookie_session_id else {
        return Ok(None);
    };

    if input.code_challenge.is_some() {
        return Ok(None);
    }

    let session = match sessions.get_by_session_code(session_id).await {
        Ok(session) => session,
        Err(AuthenticationError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };

    let Ok(session) = session.in_realm(scope) else {
        return Ok(None);
    };

    let session = session.into_inner();

    Ok(session_continues_login(&session, client_id, input, Utc::now()).then_some(session))
}

enum CodeTarget {
    Existing(Uuid),
    New(Box<AuthSession>),
}

#[derive(Debug, PartialEq, Eq)]
enum CodeIssue {
    Issued,
    PasskeyRequired {
        browser_session_id: Uuid,
    },
    ReauthenticationRequired {
        browser_session_id: Uuid,
    },
    ActionsRequired {
        required_actions: Vec<RequiredAction>,
        second_factor_pending: bool,
        browser_session_id: Uuid,
    },
    ConsentRequired {
        redirect_url: String,
        browser_session_id: Option<Uuid>,
    },
}

#[allow(clippy::too_many_arguments)]
async fn issue_login_code<ASR, ADM>(
    sessions: &ASR,
    admission: &ADM,
    scope: &RealmScope,
    user_id: Uuid,
    target: CodeTarget,
    webapp_base_url: &str,
    authorization_code: &str,
    compass_flow_id: Option<Uuid>,
    auth_evidence: Option<AuthenticationEvidence>,
) -> Result<CodeIssue, CoreError>
where
    ASR: AuthSessionRepository,
    ADM: LoginAdmissionPort,
{
    let brokered = VerifiedFactor::now(user_id, AuthenticationFactor::IdentityProvider);
    let (auth_session, opened_here) = match target {
        CodeTarget::Existing(auth_session_id) => {
            let mut auth_session = sessions
                .get_by_session_code(auth_session_id)
                .await?
                .in_realm(scope)
                .map_err(|_| CoreError::SessionNotFound)?
                .into_inner();
            if auth_session.expires_at <= Utc::now() {
                return Err(CoreError::SessionExpired);
            }
            sessions
                .record_verified_factor(auth_session_id, brokered)
                .await?;
            auth_session.verified_factors.push(brokered);
            (auth_session, false)
        }
        CodeTarget::New(mut auth_session) => {
            auth_session.verified_factors.push(brokered);
            sessions.create(&auth_session).await?;
            (*auth_session, true)
        }
    };

    let mut auth_session = auth_session;
    if let Some(evidence) = auth_evidence {
        sessions
            .record_authentication(auth_session.id, user_id, evidence.clone())
            .await?;
        auth_session.auth_evidence = Some(evidence);
        auth_session.user_id = Some(user_id);
    }
    let auth_session_id = auth_session.id;
    let admitted = admission
        .admit(AdmitLoginInput {
            primary_authentication: true,
            user_id,
            auth_session,
            scope: scope.clone(),
            webapp_base_url: webapp_base_url.to_string(),
        })
        .await;
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(CoreError::PasskeyAuthenticationRequired) => {
            return Ok(CodeIssue::PasskeyRequired {
                browser_session_id: auth_session_id,
            });
        }
        Err(CoreError::ReauthenticationRequired) => {
            return Ok(CodeIssue::ReauthenticationRequired {
                browser_session_id: auth_session_id,
            });
        }
        Err(error) => return Err(error),
    };

    if let LoginAdmission::ActionsRequired {
        required_actions,
        second_factor_pending,
    } = &admitted
    {
        // Bind the proved identity before issuing a limited action cookie. No
        // authorization code is created while local requirements remain.
        sessions.update_user_id(auth_session_id, user_id).await?;
        return Ok(CodeIssue::ActionsRequired {
            required_actions: required_actions.clone(),
            second_factor_pending: *second_factor_pending,
            browser_session_id: auth_session_id,
        });
    }

    if let LoginAdmission::ConsentRequired { redirect_url } = admitted {
        return Ok(CodeIssue::ConsentRequired {
            redirect_url,
            browser_session_id: opened_here.then_some(auth_session_id),
        });
    }

    if !opened_here {
        sessions.update_user_id(auth_session_id, user_id).await?;
    }
    sessions
        .update_code(auth_session_id, authorization_code.to_string())
        .await?;
    if let Some(flow_id) = compass_flow_id.filter(|_| !opened_here) {
        sessions
            .update_compass_flow_id(auth_session_id, flow_id)
            .await?;
    }

    Ok(CodeIssue::Issued)
}

impl<RR, IR, BR, LR, CR, RUR, UR, ASR, OC, ADM> BrokerService
    for BrokerServiceImpl<RR, IR, BR, LR, CR, RUR, UR, ASR, OC, ADM>
where
    RR: RealmRepository,
    IR: IdentityProviderRepository,
    BR: BrokerAuthSessionRepository,
    LR: IdentityProviderLinkRepository,
    CR: ClientRepository,
    RUR: RedirectUriRepository,
    UR: UserRepository,
    ASR: AuthSessionRepository,
    OC: OAuthClient,
    ADM: LoginAdmissionPort,
{
    #[instrument(
        skip(self, input),
        fields(
            realm.name = %input.realm_name,
            provider.alias = %input.alias,
            client.id = %input.client_id,
        )
    )]
    async fn initiate_login(
        &self,
        input: BrokerLoginInput,
    ) -> Result<BrokerLoginOutput, CoreError> {
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let client = self
            .client_repository
            .get_by_client_id(input.client_id.clone(), scope.id())
            .await
            .map_err(|_| CoreError::ClientNotFound)?
            .in_realm(&scope)?
            .into_inner();

        self.validate_redirect_uri(client.id, &input.redirect_uri)
            .await?;

        // 3. Get identity provider by alias
        let idp = self
            .identity_provider_repository
            .get_identity_provider_by_realm_and_alias(scope.id(), &input.alias)
            .await?
            .ok_or(CoreError::ProviderNotFound)?;

        if !idp.enabled {
            return Err(CoreError::ProviderDisabled);
        }

        let challenge_method = input
            .code_challenge_method
            .as_deref()
            .map(|method| {
                method
                    .parse::<CodeChallengeMethod>()
                    .map_err(|_| CoreError::InvalidRequest)
            })
            .transpose()?;

        let resumed = resumable_session(
            self.auth_session_repository.as_ref(),
            &scope,
            client.id,
            &input,
        )
        .await?;

        let (has_challenge, effective_method) = match &resumed {
            Some(session) => (
                session.code_challenge.is_some(),
                session.code_challenge_method.clone(),
            ),
            None => (input.code_challenge.is_some(), challenge_method),
        };

        if client.require_pkce
            && !(has_challenge && effective_method == Some(CodeChallengeMethod::S256))
        {
            return Err(CoreError::PkceRequired);
        }

        // 4. Parse OAuth config from idp.config
        let oauth_config: OAuthProviderConfig = idp.config.clone().try_into().map_err(|e| {
            error!("error: {e}");
            e
        })?;

        // 5. Generate secure random state for CSRF protection
        let broker_state = Self::generate_random_string(32);

        // 6. Generate PKCE if enabled
        let (code_verifier, code_challenge) = if oauth_config.use_pkce.unwrap_or(false) {
            let verifier = Self::generate_pkce_verifier();
            let challenge = Self::generate_pkce_challenge(&verifier);
            (Some(verifier), Some(challenge))
        } else {
            (None, None)
        };

        // 7. Create broker session
        let mut request = CreateBrokerAuthSessionRequest {
            realm_id: scope.id().into(),
            identity_provider_id: idp.id.into(),
            client_id: client.id,
            redirect_uri: input.redirect_uri.clone(),
            response_type: input.response_type.clone(),
            scope: input.scope.clone().unwrap_or_default(),
            state: input.state.clone(),
            nonce: input.nonce.clone(),
            broker_state: broker_state.clone(),
            code_verifier,
            code_challenge: input.code_challenge.clone(),
            code_challenge_method: input.code_challenge_method.clone(),
            auth_session_id: resumed.as_ref().map(|session| session.id),
            expires_at: broker_session_expiry(resumed.as_ref(), Utc::now()),
        };

        if let Some(original) = &resumed {
            // The login page deliberately carries only routing hints. The saved
            // authorization request remains authoritative for this transaction.
            request.redirect_uri = original.redirect_uri.clone();
            request.response_type = original
                .response_type
                .clone()
                .ok_or(CoreError::InvalidSession)?;
            request.scope = original.scope.clone().unwrap_or_default();
            request.state = original.state.clone();
            request.nonce = original.nonce.clone();
            request.code_challenge = original.code_challenge.clone();
            request.code_challenge_method = original
                .code_challenge_method
                .as_ref()
                .map(ToString::to_string);
        }
        let broker_session = self.broker_session_repository.create(request).await?;

        // 8. Build IdP authorization URL
        let callback_url = format!(
            "{}/realms/{}/broker/{}/endpoint",
            input.base_url, input.realm_name, input.alias
        );

        let authorization_url = self.build_authorization_url(
            &oauth_config,
            &callback_url,
            &broker_state,
            code_challenge.as_deref(),
            if oauth_config.apple.is_some() {
                Some(&broker_state)
            } else {
                broker_session.nonce.as_deref()
            },
        );

        Ok(BrokerLoginOutput {
            authorization_url,
            broker_session_id: broker_session.id,
        })
    }

    #[instrument(
        skip(self, input),
        fields(
            realm.name = %input.realm_name,
            provider.alias = %input.alias,
        )
    )]
    async fn handle_callback(
        &self,
        input: BrokerCallbackInput,
    ) -> Result<BrokerCallbackOutput, CoreError> {
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        // 1. Handle IdP errors - redirect to client with error
        if let Some(error) = &input.error {
            let broker_session = self
                .broker_session_repository
                .get_by_broker_state(&input.state)
                .await?
                .in_realm(&scope)
                .map_err(|_| CoreError::BrokerSessionNotFound)?
                .ok_or(CoreError::BrokerSessionNotFound)?;

            let error_desc = input.error_description.as_deref().unwrap_or("");
            let mut redirect_url = broker_session.get().redirect_uri.clone();
            redirect_url.push_str(&format!(
                "?error={}&error_description={}",
                urlencoding::encode(error),
                urlencoding::encode(error_desc)
            ));
            if let Some(state) = &broker_session.get().state {
                redirect_url.push_str(&format!("&state={}", urlencoding::encode(state)));
            }

            // Clean up the broker session
            self.broker_session_repository
                .delete(&broker_session)
                .await?;

            return Err(CoreError::IdpAuthenticationFailed(format!(
                "{}: {}",
                error, error_desc
            )));
        }

        // 2. Validate code is present
        let code = input
            .code
            .as_ref()
            .ok_or(CoreError::MissingAuthorizationCode)?;

        // 3. Lookup broker session by state
        let broker_session = self
            .broker_session_repository
            .get_by_broker_state(&input.state)
            .await?
            .in_realm(&scope)
            .map_err(|_| CoreError::BrokerSessionNotFound)?
            .ok_or(CoreError::BrokerSessionNotFound)?;

        let session = broker_session.get();

        // 4. Check expiration
        if session.is_expired() {
            self.broker_session_repository
                .delete(&broker_session)
                .await?;
            return Err(CoreError::BrokerSessionExpired);
        }

        // 5. Resolve realm and IdP
        let realm = scope.realm().clone();

        let idp = self
            .identity_provider_repository
            .get_identity_provider_by_id(session.identity_provider_id.into())
            .await?
            .ok_or(CoreError::ProviderNotFound)?
            .in_realm(&scope)?;

        let client = self
            .client_repository
            .get_by_id(scope.id(), session.client_id)
            .await?
            .in_realm(&scope)?
            .into_inner();

        let mut oauth_config: OAuthProviderConfig = idp.get().config.clone().try_into()?;
        oauth_config.provider_id = Some(idp.get().provider_id.clone());

        // Start compass flow for broker authentication
        let flow_id = self.flow_recorder.start_flow(
            &realm,
            Some(client.client_id.clone()),
            format!("broker_{}", idp.get().alias),
            input.ip_address.clone(),
            input.user_agent.clone(),
        );

        // Step 1: IdP Redirect (the user was redirected to the external IdP)
        self.flow_recorder.record_step(
            flow_id.clone(),
            FlowStepName::IdpRedirect,
            StepOutcome::success(),
        );

        // 6. Exchange authorization code for tokens (IdP callback)
        let callback_url = format!(
            "{}/realms/{}/broker/{}/endpoint",
            input.base_url,
            scope.name(),
            idp.get().alias
        );

        // Only the IdP's own error fields. The callback also carries `code` and
        // `state`; those are credentials, not diagnostics, and the dashboard
        // renders whatever lands in this column.
        let idp_error = [
            input.error.as_ref().map(|e| format!("error={e}")),
            input
                .error_description
                .as_ref()
                .map(|d| format!("error_description={d}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        let idp_error = (!idp_error.is_empty()).then(|| idp_error.join("&"));

        let client_secret = provider_client_secret(&oauth_config).await?;
        let cred_start = Utc::now();
        let token_response = match self
            .oauth_client
            .exchange_code(
                &oauth_config.token_url,
                code,
                &callback_url,
                &oauth_config.client_id,
                &client_secret,
                session.code_verifier.as_deref(),
            )
            .await
        {
            Ok(response) => {
                let duration = (Utc::now() - cred_start).num_milliseconds();
                // Step 2: IdP Callback (received tokens from external IdP)
                self.flow_recorder.record_step(
                    flow_id.clone(),
                    FlowStepName::IdpCallback,
                    StepOutcome::success()
                        .with_duration(duration)
                        .with_details(serde_json::json!({ "provider": idp.get().alias })),
                );
                response
            }
            Err(e) => {
                let duration = (Utc::now() - cred_start).num_milliseconds();
                self.flow_recorder.record_step(
                    flow_id.clone(),
                    FlowStepName::IdpCallback,
                    StepOutcome::failure(format!("{:?}", e))
                        .with_duration(duration)
                        .with_message(idp_error),
                );
                self.flow_recorder
                    .complete_flow(flow_id, FlowStatus::Failure, duration, None);
                return Err(e);
            }
        };

        // 7. Extract user info from tokens
        let expected_nonce = if oauth_config.apple.is_some() {
            Some(session.broker_state.as_str())
        } else {
            session.nonce.as_deref()
        };
        let (mut user_info, upstream_iss, upstream_sub, authenticated_at) = if let Some(id_token) =
            token_response
                .id_token
                .as_ref()
                .filter(|_| oauth_config.jwks_url.is_some() && oauth_config.issuer.is_some())
        {
            let verified = self
                .verify_id_token(id_token, &oauth_config, expected_nonce)
                .await?;
            info!(provider = %idp.get().alias,
                email_verified_present = verified.get("email_verified").is_some(),
                email_verified_boolean = ?verified.get("email_verified").and_then(serde_json::Value::as_bool),
                "verified broker ID token email assurance");
            let issuer = verified["iss"].as_str().map(str::to_owned);
            let subject = verified["sub"].as_str().map(str::to_owned);
            let authenticated_at = verified
                .get("auth_time")
                .and_then(|v| v.as_i64())
                .filter(|time| *time >= 0 && *time <= Utc::now().timestamp());
            (
                verified_provider_user_info(verified, &oauth_config)?,
                issuer,
                subject,
                authenticated_at,
            )
        } else {
            (
                self.extract_user_info(&oauth_config, &token_response, expected_nonce)
                    .await?,
                None,
                None,
                None,
            )
        };
        let evidence = AuthenticationEvidence {
            method: AuthenticationProof::Federated {
                provider: idp.get().alias.clone(),
                upstream_iss,
                upstream_sub,
            },
            authenticated_at,
            otp_verified: false,
            asserted_acr: None,
        };

        if oauth_config.apple.is_some() {
            apply_apple_profile(&mut user_info, input.user.as_deref())?;
        }

        // 8. Find or create user
        let (user, is_new_user, pending_provider_link) = self
            .find_or_create_user(&scope, &idp, &user_info, Some(&token_response.access_token))
            .await?;

        if user.as_ref().is_some_and(|user| !user.enabled) {
            return Err(CoreError::UserDisabled);
        }

        if let Some(mut intent) = pending_provider_link {
            // A new, unbound transaction prevents an older sign-in email or login
            // action cookie from being reused as consent to connect this provider.
            let challenge_method = session
                .code_challenge_method
                .as_deref()
                .map(|m| {
                    m.parse::<CodeChallengeMethod>()
                        .map_err(|_| CoreError::InvalidRequest)
                })
                .transpose()?;
            let mut pending = AuthSession::new(AuthSessionParams {
                realm_id: scope.id(),
                client_id: session.client_id,
                protocol: AuthProtocol::OpenIdConnect,
                redirect_uri: session.redirect_uri.clone(),
                response_type: Some(session.response_type.clone()),
                scope: Some(session.scope.clone()),
                state: session.state.clone(),
                nonce: session.nonce.clone(),
                user_id: None,
                code: None,
                authenticated: false,
                webauthn_challenge: None,
                webauthn_challenge_issued_at: None,
                compass_flow_id: flow_id.as_ref().map(|id| id.0),
                code_challenge: session.code_challenge.clone(),
                code_challenge_method: challenge_method,
                prompt_consent: false,
                issuer: None,
                resource: None,
                max_age: None,
                acr_values: None,
                acr_essential: false,
            });
            if let Some(original_id) = session.auth_session_id {
                let original = self
                    .auth_session_repository
                    .get_by_session_code(original_id)
                    .await?
                    .in_realm(&scope)?
                    .into_inner();
                let mismatched_field = [
                    (original.client_id != session.client_id, "client_id"),
                    (
                        original.redirect_uri != session.redirect_uri,
                        "redirect_uri",
                    ),
                    (original.state != session.state, "state"),
                    (original.nonce != session.nonce, "nonce"),
                    (
                        original.code_challenge != session.code_challenge,
                        "code_challenge",
                    ),
                    (
                        original
                            .code_challenge_method
                            .as_ref()
                            .map(ToString::to_string)
                            != session.code_challenge_method,
                        "code_challenge_method",
                    ),
                    (
                        original.response_type.as_deref() != Some(session.response_type.as_str()),
                        "response_type",
                    ),
                    (
                        original.scope.as_deref().unwrap_or_default() != session.scope,
                        "scope",
                    ),
                ]
                .into_iter()
                .find_map(|(mismatch, field)| mismatch.then_some(field));
                if let Some(field) = mismatched_field {
                    warn!(
                        reason = "broker_transaction_mismatch",
                        field, "refusing broker callback"
                    );
                    return Err(CoreError::InvalidSession);
                }
                pending = pending_connection_session(original, intent.user_id, session.expires_at)?;
            }
            pending.expires_at = pending.expires_at.min(session.expires_at);
            intent.remember_me = pending.remember_me;
            self.auth_session_repository.create(&pending).await?;
            self.broker_session_repository
                .delete(&broker_session)
                .await?;
            return Ok(BrokerCallbackOutput {
                redirect_url: format!(
                    "{}/realms/{}/authentication/connect-identity-provider?provider={}",
                    input.webapp_base_url.trim_end_matches('/'),
                    input.realm_name,
                    urlencoding::encode(&intent.provider_name)
                ),
                authorization_code: None,
                user_id: intent.user_id,
                is_new_user: false,
                client_id: client.client_id,
                browser_session_id: Some(pending.id),
                required_actions: Vec::new(),
                second_factor_pending: false,
                pending_provider_link: Some(intent),
            });
        }

        let user = user.ok_or(CoreError::InvalidRequest)?;

        // 9. Create or update auth session with authorization code
        let authorization_code = Self::generate_random_string(32);

        let target = match session.auth_session_id {
            Some(auth_session_id) => CodeTarget::Existing(auth_session_id),
            None => {
                let challenge_method = session
                    .code_challenge_method
                    .as_deref()
                    .map(|method| {
                        method.parse::<CodeChallengeMethod>().map_err(|_| {
                            warn!("broker session carries an unusable code_challenge_method");
                            CoreError::InvalidRequest
                        })
                    })
                    .transpose()?;

                CodeTarget::New(Box::new(AuthSession::new(AuthSessionParams {
                    realm_id: scope.id(),
                    client_id: session.client_id,
                    protocol: AuthProtocol::OpenIdConnect,
                    redirect_uri: session.redirect_uri.clone(),
                    response_type: Some(session.response_type.clone()),
                    scope: Some(session.scope.clone()),
                    state: session.state.clone(),
                    nonce: session.nonce.clone(),
                    user_id: Some(user.id),
                    code: None,
                    authenticated: false,
                    webauthn_challenge: None,
                    webauthn_challenge_issued_at: None,
                    compass_flow_id: flow_id.as_ref().map(|id| id.0),
                    code_challenge: session.code_challenge.clone(),
                    code_challenge_method: challenge_method,
                    prompt_consent: false,
                    issuer: None,
                    resource: None,
                    max_age: None,
                    acr_values: None,
                    acr_essential: false,
                })))
            }
        };

        let issue = issue_login_code(
            self.auth_session_repository.as_ref(),
            self.admission.as_ref(),
            &scope,
            user.id,
            target,
            &input.webapp_base_url,
            &authorization_code,
            flow_id.as_ref().map(|id| id.0),
            Some(evidence),
        )
        .await?;

        // 10. Clean up broker session
        self.broker_session_repository
            .delete(&broker_session)
            .await?;

        if let CodeIssue::ReauthenticationRequired { browser_session_id } = &issue {
            return Ok(BrokerCallbackOutput {
                redirect_url: format!(
                    "{}/realms/{}/authentication/login?reauthentication_required=true",
                    input.webapp_base_url.trim_end_matches('/'),
                    input.realm_name
                ),
                authorization_code: None,
                user_id: user.id,
                is_new_user,
                client_id: client.client_id,
                browser_session_id: Some(*browser_session_id),
                required_actions: Vec::new(),
                second_factor_pending: false,
                pending_provider_link: None,
            });
        }

        if let CodeIssue::PasskeyRequired { browser_session_id } = &issue {
            return Ok(BrokerCallbackOutput {
                redirect_url: format!(
                    "{}/realms/{}/authentication/login?passkey_required=true",
                    input.webapp_base_url.trim_end_matches('/'),
                    input.realm_name
                ),
                authorization_code: None,
                user_id: user.id,
                is_new_user,
                client_id: client.client_id,
                browser_session_id: Some(*browser_session_id),
                required_actions: Vec::new(),
                second_factor_pending: false,
                pending_provider_link: None,
            });
        }

        if let CodeIssue::ActionsRequired {
            required_actions,
            second_factor_pending,
            browser_session_id,
        } = &issue
        {
            let page = if *second_factor_pending {
                "otp".to_string()
            } else {
                let action = required_actions
                    .first()
                    .ok_or(CoreError::InternalServerError)?;
                format!(
                    "required-action?execution={}",
                    action.to_string().to_uppercase()
                )
            };
            return Ok(BrokerCallbackOutput {
                redirect_url: format!(
                    "{}/realms/{}/authentication/{page}",
                    input.webapp_base_url.trim_end_matches('/'),
                    input.realm_name
                ),
                authorization_code: None,
                user_id: user.id,
                is_new_user,
                client_id: client.client_id,
                browser_session_id: Some(*browser_session_id),
                required_actions: required_actions.clone(),
                second_factor_pending: *second_factor_pending,
                pending_provider_link: None,
            });
        }

        if let CodeIssue::ConsentRequired {
            redirect_url,
            browser_session_id,
        } = issue
        {
            return Ok(BrokerCallbackOutput {
                redirect_url,
                authorization_code: None,
                user_id: user.id,
                is_new_user,
                client_id: client.client_id,
                browser_session_id,
                required_actions: Vec::new(),
                second_factor_pending: false,
                pending_provider_link: None,
            });
        }

        // 11. Build redirect URL back to client
        let mut redirect_url = session.redirect_uri.clone();
        redirect_url.push_str(&format!(
            "?code={}",
            urlencoding::encode(&authorization_code)
        ));
        if let Some(state) = &session.state {
            redirect_url.push_str(&format!("&state={}", urlencoding::encode(state)));
        }

        Ok(BrokerCallbackOutput {
            redirect_url,
            authorization_code: Some(authorization_code),
            user_id: user.id,
            is_new_user,
            client_id: client.client_id,
            browser_session_id: None,
            required_actions: Vec::new(),
            second_factor_pending: false,
            pending_provider_link: None,
        })
    }

    async fn extract_user_info(
        &self,
        config: &OAuthProviderConfig,
        token_response: &OAuthTokenResponse,
        expected_nonce: Option<&str>,
    ) -> Result<BrokeredUserInfo, CoreError> {
        if let Some(id_token) = &token_response.id_token
            && config.jwks_url.is_some()
            && config.issuer.is_some()
        {
            let claims = self
                .verify_id_token(id_token, config, expected_nonce)
                .await?;
            return verified_provider_user_info(claims, config);
        }

        // Tenant-independent identity requires a verified tenant and subject.
        if config.issuer.as_deref() == Some(MICROSOFT_TENANT_ISSUER) {
            return Err(CoreError::InvalidIdToken);
        }

        // Fall back to userinfo endpoint
        if let Some(userinfo_url) = &config.userinfo_url {
            return self
                .oauth_client
                .fetch_userinfo(
                    userinfo_url,
                    &token_response.access_token,
                    config.provider_id.as_deref(),
                )
                .await;
        }

        Err(CoreError::IdpUserInfoFailed(
            "No ID token and no userinfo endpoint configured".to_string(),
        ))
    }
}

fn plan_linked_email_update(
    user: &User,
    idp: &IdentityProvider,
    user_info: &BrokeredUserInfo,
) -> Option<EmailReconciliation> {
    if !idp.trust_email {
        return None;
    }

    let upstream_verified = user_info.email_verified.unwrap_or(false);
    match (&user.email, &user_info.email) {
        (Some(local_email), Some(upstream_email))
            if !user.email_verified
                && upstream_verified
                && local_email.eq_ignore_ascii_case(upstream_email) =>
        {
            Some(EmailReconciliation::VerifyMatching {
                email: local_email.clone(),
            })
        }
        (None, Some(upstream_email)) => Some(EmailReconciliation::BackfillMissing {
            email: upstream_email.clone(),
            verified: upstream_verified,
        }),
        _ => None,
    }
}

async fn reconcile_linked_user_email<UR>(
    users: &UR,
    idp: &Scoped<IdentityProvider>,
    scoped_user: Scoped<User>,
    user_info: &BrokeredUserInfo,
) -> Result<User, CoreError>
where
    UR: UserRepository,
{
    let Some(plan) = plan_linked_email_update(scoped_user.get(), idp.get(), user_info) else {
        return Ok(scoped_user.into_inner());
    };

    let is_backfill = match &plan {
        EmailReconciliation::VerifyMatching { .. } => false,
        EmailReconciliation::BackfillMissing { email, .. } => {
            if users
                .get_by_email(email, scoped_user.get().realm_id)
                .await?
                .is_some()
            {
                return Ok(scoped_user.into_inner());
            }
            true
        }
    };

    match users.reconcile_email(&scoped_user, plan).await {
        Ok(mut updated) => {
            let previous = scoped_user.into_inner();
            updated.required_actions = previous.required_actions;
            updated.realm = previous.realm;
            Ok(updated)
        }
        Err(CoreError::EmailAlreadyExists) if is_backfill => Ok(scoped_user.into_inner()),
        Err(error) => Err(error),
    }
}

async fn provider_client_secret(config: &OAuthProviderConfig) -> Result<String, CoreError> {
    let Some(apple) = &config.apple else {
        return Ok(config.client_secret.clone());
    };
    config.validate()?;
    let pem = tokio::fs::read(&apple.key_file).await.map_err(|_| {
        warn!("Apple signing key is unavailable");
        CoreError::InvalidProviderConfiguration("Apple signing key is unavailable".into())
    })?;
    sign_apple_client_secret(config, &pem, Utc::now().timestamp())
}

fn sign_apple_client_secret(
    config: &OAuthProviderConfig,
    pem: &[u8],
    now: i64,
) -> Result<String, CoreError> {
    config.validate()?;
    let apple = config.apple.as_ref().ok_or(CoreError::InvalidRequest)?;
    let key = jsonwebtoken::EncodingKey::from_ec_pem(pem).map_err(|_| {
        warn!("Apple signing key is invalid");
        CoreError::InvalidProviderConfiguration("Apple signing key is invalid".into())
    })?;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(apple.key_id.clone());
    // Short-lived assertions avoid retaining a six-month bearer client secret.
    jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss": apple.team_id, "sub": config.client_id,
            "aud": "https://appleid.apple.com", "iat": now, "exp": now + 300
        }),
        &key,
    )
    .map_err(|_| {
        CoreError::InvalidProviderConfiguration("Apple client assertion signing failed".into())
    })
}

fn apply_apple_profile(info: &mut BrokeredUserInfo, user: Option<&str>) -> Result<(), CoreError> {
    let Some(user) = user else {
        return Ok(());
    };
    // Apple sends this only on first consent. It is untrusted display data;
    // never copy its email or identifiers over the verified token's claims.
    if user.len() > 4096 {
        return Err(CoreError::InvalidRequest);
    }
    let profile: serde_json::Value =
        serde_json::from_str(user).map_err(|_| CoreError::InvalidRequest)?;
    let name = |key: &str| -> Result<Option<String>, CoreError> {
        let Some(value) = profile.get("name").and_then(|n| n.get(key)) else {
            return Ok(None);
        };
        let value = value.as_str().ok_or(CoreError::InvalidRequest)?;
        if value.len() > 256 || value.chars().any(char::is_control) {
            return Err(CoreError::InvalidRequest);
        }
        Ok(Some(value.to_owned()))
    };
    info.given_name = name("firstName")?;
    info.family_name = name("lastName")?;
    Ok(())
}

fn may_link_by_email(
    trust_email: bool,
    upstream_email_verified: Option<bool>,
    local_email_verified: bool,
) -> bool {
    trust_email && upstream_email_verified.unwrap_or(false) && local_email_verified
}

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::Duration;
    use ferriskey_security::jwt::entities::{JwkMaterial, JwtKeyPair, SigningAlgorithm};
    use uuid::Uuid;

    fn apple_config() -> OAuthProviderConfig {
        serde_json::json!({
            "client_id": "com.example.signin",
            "authorization_url": "https://appleid.apple.com/auth/authorize",
            "token_url": "https://appleid.apple.com/auth/token",
            "jwks_url": "https://appleid.apple.com/auth/keys",
            "issuer": "https://appleid.apple.com",
            "scopes": ["name", "email"],
            "apple": {"team_id":"TEAM", "key_id":"KEY", "key_file":"/etc/apple.p8"}
        })
        .try_into()
        .unwrap()
    }

    #[test]
    fn apple_assertion_is_es256_short_lived_and_bound_to_services_id() {
        let config = apple_config();
        use p256::elliptic_curve::Generate;
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
        let key = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let private = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let public = key.public_key().to_public_key_pem(LineEnding::LF).unwrap();
        let now = Utc::now().timestamp();
        let token = sign_apple_client_secret(&config, private.as_bytes(), now).unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEY"));
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&["https://appleid.apple.com"]);
        validation.set_issuer(&["TEAM"]);
        let claims = jsonwebtoken::decode::<serde_json::Value>(
            &token,
            &jsonwebtoken::DecodingKey::from_ec_pem(public.as_bytes()).unwrap(),
            &validation,
        )
        .unwrap()
        .claims;
        assert_eq!(claims["sub"], "com.example.signin");
        assert_eq!(claims["iat"], now);
        assert_eq!(claims["exp"], now + 300);
    }

    #[test]
    fn apple_signing_cannot_target_another_endpoint_or_issuer() {
        for field in ["authorization_url", "token_url", "jwks_url", "issuer"] {
            let mut value = serde_json::to_value(apple_config()).unwrap();
            value[field] = serde_json::json!("https://attacker.example");
            assert!(OAuthProviderConfig::try_from(value).is_err(), "{field}");
        }
        let mut config = apple_config();
        config.apple.as_mut().unwrap().key_file = "relative.p8".into();
        assert!(config.validate().is_err());
        assert!(sign_apple_client_secret(&apple_config(), b"invalid-key", 1).is_err());
    }

    #[test]
    fn apple_first_consent_profile_cannot_override_verified_identity() {
        let mut info = BrokeredUserInfo {
            subject: "signed-sub".into(),
            email: Some("signed@privaterelay.appleid.com".into()),
            email_verified: Some(true),
            ..Default::default()
        };
        apply_apple_profile(&mut info, Some(r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"attacker@example.com","sub":"attacker","email_verified":false}"#)).unwrap();
        assert_eq!(info.subject, "signed-sub");
        assert_eq!(
            info.email.as_deref(),
            Some("signed@privaterelay.appleid.com")
        );
        assert_eq!(info.email_verified, Some(true));
        assert_eq!(info.given_name.as_deref(), Some("Ada"));
        assert_eq!(info.family_name.as_deref(), Some("Lovelace"));
        apply_apple_profile(&mut info, None).unwrap();
        assert_eq!(info.given_name.as_deref(), Some("Ada"));
        assert!(apply_apple_profile(&mut info, Some("not json")).is_err());
        assert!(apply_apple_profile(&mut info, Some(&"x".repeat(4097))).is_err());
    }

    const ISSUER: &str = "https://idp.example.com";
    const AUDIENCE: &str = "ferriskey-client";

    struct IdpKey {
        encoding: jsonwebtoken::EncodingKey,
        jwks: serde_json::Value,
    }

    fn idp_key(kid: &str) -> IdpKey {
        let (private_pem, public_pem) =
            JwtKeyPair::generate(SigningAlgorithm::Rs256).expect("generate rsa key");
        let key_pair = JwtKeyPair::from_pem(
            SigningAlgorithm::Rs256,
            &private_pem,
            &public_pem,
            "",
            Uuid::nil(),
            Uuid::nil(),
        )
        .expect("idp key pair");
        let JwkMaterial::Rsa { n, e } = key_pair.to_jwk_key().expect("idp jwk").material else {
            panic!("an rsa key publishes n and e");
        };
        let encoding = key_pair.encoding_key;
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "kid": kid,
                "alg": "RS256",
                "n": n,
                "e": e,
            }]
        });

        IdpKey { encoding, jwks }
    }

    fn sign(key: &IdpKey, kid: &str, claims: serde_json::Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(kid.to_string());
        jsonwebtoken::encode(&header, &claims, &key.encoding).expect("sign id_token")
    }

    fn claims(overrides: serde_json::Value) -> serde_json::Value {
        let mut base = serde_json::json!({
            "sub": "idp-user-1",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "exp": (Utc::now() + Duration::minutes(5)).timestamp(),
            "iat": Utc::now().timestamp(),
            "nonce": "the-nonce",
        });

        for (k, v) in overrides.as_object().expect("object").iter() {
            base[k] = v.clone();
        }

        base
    }

    fn claims_without(name: &str) -> serde_json::Value {
        let mut base = claims(serde_json::json!({}));
        base.as_object_mut().expect("object").remove(name);
        base
    }

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

    fn microsoft_claims(tenant: &str) -> serde_json::Value {
        claims(serde_json::json!({
            "tid": tenant,
            "iss": MICROSOFT_TENANT_ISSUER.replace("{tenantid}", tenant),
        }))
    }

    fn verify_microsoft(
        key: &IdpKey,
        claims: serde_json::Value,
    ) -> Result<serde_json::Value, CoreError> {
        verify_id_token_against_jwks(
            &sign(key, "kid-1", claims),
            &key.jwks,
            MICROSOFT_TENANT_ISSUER,
            AUDIENCE,
            Some("the-nonce"),
        )
    }

    #[test]
    fn microsoft_accepts_organizational_and_personal_tokens_with_scoped_keys() {
        let mut key = idp_key("kid-1");
        for tenant in [TENANT, PERSONAL_TENANT] {
            for issuer in [
                MICROSOFT_TENANT_ISSUER.to_owned(),
                MICROSOFT_TENANT_ISSUER.replace("{tenantid}", tenant),
            ] {
                key.jwks["keys"][0]["issuer"] = serde_json::json!(issuer);
                let verified = verify_microsoft(&key, microsoft_claims(tenant)).unwrap();
                assert_eq!(verified["tid"], tenant);
            }
        }
    }

    #[test]
    fn microsoft_rejects_invalid_tenants_and_issuer_mismatches() {
        let mut key = idp_key("kid-1");
        key.jwks["keys"][0]["issuer"] = serde_json::json!(MICROSOFT_TENANT_ISSUER);
        for tenant in [
            serde_json::Value::Null,
            serde_json::json!(42),
            serde_json::json!("not-a-guid"),
            serde_json::json!("11111111222233334444555555555555"),
            serde_json::json!("{11111111-2222-3333-4444-555555555555}"),
            serde_json::json!("9188040D-6C67-4C5B-B112-36A304B66DAD"),
        ] {
            let mut claims = microsoft_claims(TENANT);
            claims["tid"] = tenant;
            assert!(verify_microsoft(&key, claims).is_err());
        }
        for issuer in [
            serde_json::Value::Null,
            serde_json::json!(MICROSOFT_TENANT_ISSUER),
            serde_json::json!(MICROSOFT_TENANT_ISSUER.replace("{tenantid}", PERSONAL_TENANT)),
            serde_json::json!(format!("https://evil.example/{TENANT}/v2.0")),
        ] {
            let mut claims = microsoft_claims(TENANT);
            claims["iss"] = issuer;
            assert!(verify_microsoft(&key, claims).is_err());
        }
    }

    #[test]
    fn microsoft_requires_selected_key_issuer_scope() {
        let mut key = idp_key("kid-1");
        for issuer in [
            serde_json::Value::Null,
            serde_json::json!(42),
            serde_json::json!(MICROSOFT_TENANT_ISSUER.replace("{tenantid}", PERSONAL_TENANT)),
            serde_json::json!("https://evil.example/{tenantid}/v2.0"),
        ] {
            key.jwks["keys"][0]["issuer"] = issuer;
            assert!(verify_microsoft(&key, microsoft_claims(TENANT)).is_err());
        }
        // A different key's suitable issuer must not authorize the selected key.
        let mut decoy = key.jwks["keys"][0].clone();
        decoy["kid"] = serde_json::json!("decoy");
        decoy["issuer"] = serde_json::json!(MICROSOFT_TENANT_ISSUER);
        key.jwks["keys"].as_array_mut().unwrap().insert(0, decoy);
        assert!(verify_microsoft(&key, microsoft_claims(TENANT)).is_err());
        key.jwks["keys"][1]["issuer"] = serde_json::json!(MICROSOFT_TENANT_ISSUER);
        assert!(verify_microsoft(&key, microsoft_claims(TENANT)).is_ok());
    }

    #[test]
    fn microsoft_retains_signature_audience_nonce_and_expiry_validation() {
        let mut key = idp_key("kid-1");
        key.jwks["keys"][0]["issuer"] = serde_json::json!(MICROSOFT_TENANT_ISSUER);
        for (name, value) in [
            ("aud", serde_json::json!("other-client")),
            ("azp", serde_json::json!("other-client")),
            ("nonce", serde_json::json!("other-login")),
            (
                "exp",
                serde_json::json!((Utc::now() - Duration::hours(1)).timestamp()),
            ),
        ] {
            let mut claims = microsoft_claims(TENANT);
            claims[name] = value;
            assert!(verify_microsoft(&key, claims).is_err());
        }
        let impostor = idp_key("kid-1");
        assert!(
            verify_id_token_against_jwks(
                &sign(&impostor, "kid-1", microsoft_claims(TENANT)),
                &key.jwks,
                MICROSOFT_TENANT_ISSUER,
                AUDIENCE,
                Some("the-nonce")
            )
            .is_err()
        );
    }

    struct NoOAuthRequests;
    impl OAuthClient for NoOAuthRequests {
        async fn exchange_code(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<OAuthTokenResponse, CoreError> {
            panic!("unexpected code exchange")
        }
        async fn fetch_userinfo(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<BrokeredUserInfo, CoreError> {
            panic!("unexpected userinfo fallback")
        }
        async fn fetch_jwks(&self, _: &str) -> Result<serde_json::Value, CoreError> {
            panic!("unexpected JWKS request")
        }
    }

    #[tokio::test]
    async fn microsoft_cannot_fall_back_to_userinfo_without_verified_tenant() {
        use crate::domain::client::ports::{MockClientRepository, MockRedirectUriRepository};
        use crate::domain::realm::ports::MockRealmRepository;
        use crate::domain::user::ports::MockUserRepository;
        use ferriskey_abyss::identity_provider::{
            broker::ports::{MockBrokerAuthSessionRepository, MockIdentityProviderLinkRepository},
            ports::MockIdentityProviderRepository,
        };

        // No mock accepts any request: in particular, userinfo must never run.
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let service = BrokerServiceImpl::new(
            Arc::new(MockRealmRepository::new()),
            Arc::new(MockIdentityProviderRepository::new()),
            Arc::new(MockBrokerAuthSessionRepository::new()),
            Arc::new(MockIdentityProviderLinkRepository::new()),
            Arc::new(MockClientRepository::new()),
            Arc::new(MockRedirectUriRepository::new()),
            Arc::new(MockUserRepository::new()),
            Arc::new(MockAuthSessionRepository::new()),
            Arc::new(NoOAuthRequests),
            Arc::new(MockLoginAdmissionPort::new()),
            FlowRecorder::new(sender),
        );
        let config: OAuthProviderConfig = serde_json::from_value(serde_json::json!({
            "client_id": AUDIENCE, "client_secret": "test", "authorization_url": "https://idp.example/authorize",
            "token_url": "https://idp.example/token", "userinfo_url": "https://idp.example/userinfo",
            "jwks_url": "https://idp.example/keys", "scopes": ["openid"], "issuer": MICROSOFT_TENANT_ISSUER,
        })).unwrap();
        let response = OAuthTokenResponse {
            access_token: "test".into(),
            token_type: "Bearer".into(),
            expires_in: None,
            refresh_token: None,
            id_token: None,
            scope: None,
        };
        assert!(matches!(
            service
                .extract_user_info(&config, &response, Some("the-nonce"))
                .await,
            Err(CoreError::InvalidIdToken)
        ));
    }

    #[test]
    fn connection_proof_preserves_request_context_but_clears_prior_authority() {
        let (_, mut original) = scope_and_session();
        let user = Uuid::new_v4();
        original.user_id = Some(user);
        original.issuer = Some("https://issuer.example".into());
        original.resource = Some("https://resource.example".into());
        original.prompt_consent = true;
        original.remember_me = true;
        original.reauth_session_id = Some(Uuid::new_v4());
        original.user_session_id = Some(Uuid::new_v4());
        original.consent_token_hash = Some("previous-consent".into());
        original.max_age = Some(300);
        original.acr_values = Some("phr".into());
        original.acr_essential = true;
        original
            .verified_factors
            .push(VerifiedFactor::now(user, AuthenticationFactor::Password));
        original.auth_evidence = Some(AuthenticationEvidence::new(AuthenticationProof::EmailLink));
        original.auth_requirements = Some(
            ferriskey_domain::authentication::evidence::AuthenticationRequirements::parse(
                Some(r#"{"id_token":{"acr":{"essential":true,"value":"phr"}}}"#),
                None,
                Some(300),
                Utc::now().timestamp(),
            )
            .unwrap(),
        );
        let deadline = Utc::now() + Duration::minutes(2);
        let pending = pending_connection_session(original.clone(), user, deadline).unwrap();
        assert_ne!(pending.id, original.id);
        assert_eq!(pending.issuer, original.issuer);
        assert_eq!(pending.auth_requirements, original.auth_requirements);
        assert!(pending.auth_evidence.is_none());
        assert_eq!(pending.resource, original.resource);
        assert_eq!(pending.code_challenge, original.code_challenge);
        assert_eq!(pending.state, original.state);
        assert_eq!(pending.nonce, original.nonce);
        assert!(pending.prompt_consent && pending.remember_me);
        assert_eq!(pending.reauth_session_id, original.reauth_session_id);
        assert_eq!(pending.max_age, original.max_age);
        assert_eq!(pending.acr_values, original.acr_values);
        assert!(pending.acr_essential, "an essential acr request survives");
        assert!(
            pending.verified_factors.is_empty(),
            "no factor of the old transaction counts towards the new one"
        );
        assert_eq!(pending.expires_at, deadline);
        assert!(
            pending.user_id.is_none()
                && pending.user_session_id.is_none()
                && pending.consent_token_hash.is_none()
        );
        assert!(pending_connection_session(original.clone(), Uuid::new_v4(), deadline).is_err());
        original.authenticated = true;
        assert!(pending_connection_session(original, user, deadline).is_err());
    }

    /// A trusted provider sign-up creates the account and records it once, as
    /// registration does (`user_created` and the `user.created` webhook), also
    /// when the provider link written after it fails.
    #[tokio::test]
    async fn a_trusted_provider_sign_up_records_the_new_account() {
        use crate::domain::{
            client::ports::{MockClientRepository, MockRedirectUriRepository},
            common::services::tests::{create_test_realm_with_name, create_test_user},
            realm::ports::MockRealmRepository,
            user::ports::MockUserRepository,
        };
        use ferriskey_abyss::identity_provider::{
            IdentityProviderCreationConfig,
            broker::ports::{MockBrokerAuthSessionRepository, MockIdentityProviderLinkRepository},
            ports::MockIdentityProviderRepository,
        };
        for link_fails in [false, true] {
            let realm = create_test_realm_with_name("test");
            let user = create_test_user(realm.id);
            let scope = RealmScope::from_realm(realm.clone());
            let provider = IdentityProvider::new(IdentityProviderCreationConfig {
                realm_id: realm.id,
                alias: "google".into(),
                provider_id: "oidc".into(),
                enabled: true,
                display_name: None,
                first_broker_login_flow_alias: None,
                post_broker_login_flow_alias: None,
                store_token: false,
                add_read_token_role_on_create: false,
                trust_email: true,
                link_only: false,
                config: serde_json::from_value(serde_json::json!({})).unwrap(),
            });
            let provider = Unscoped::new(provider).in_realm(&scope).unwrap();
            let mut links = MockIdentityProviderLinkRepository::new();
            links
                .expect_get_by_provider_and_external_id()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            links.expect_create().times(1).returning(move |request| {
                Box::pin(async move {
                    if link_fails {
                        return Err(CoreError::InternalServerError);
                    }
                    Ok(IdentityProviderLink {
                        id: Uuid::new_v4(),
                        user_id: request.user_id,
                        identity_provider_id: request.identity_provider_id.into(),
                        identity_provider_user_id: request.identity_provider_user_id,
                        identity_provider_username: request.identity_provider_username,
                        token: None,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                    })
                })
            });
            let mut users = MockUserRepository::new();
            users
                .expect_get_by_email()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            let created_user = user.clone();
            users.expect_create_user().times(1).returning(move |_| {
                let created_user = created_user.clone();
                Box::pin(async move { Ok(created_user) })
            });
            let mut admission = MockLoginAdmissionPort::new();
            let expected = user.id;
            admission
                .expect_record_account_created()
                .withf(move |recorded| recorded.id == expected)
                .times(1)
                .returning(|_| Box::pin(async {}));
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let service = BrokerServiceImpl::new(
                Arc::new(MockRealmRepository::new()),
                Arc::new(MockIdentityProviderRepository::new()),
                Arc::new(MockBrokerAuthSessionRepository::new()),
                Arc::new(links),
                Arc::new(MockClientRepository::new()),
                Arc::new(MockRedirectUriRepository::new()),
                Arc::new(users),
                Arc::new(MockAuthSessionRepository::new()),
                Arc::new(NoOAuthRequests),
                Arc::new(admission),
                FlowRecorder::new(sender),
            );
            let info = BrokeredUserInfo {
                subject: "google:subject".into(),
                email: user.email.clone(),
                email_verified: Some(true),
                ..Default::default()
            };
            let result = service
                .find_or_create_user(&scope, &provider, &info, None)
                .await;
            if link_fails {
                // The account exists even though linking failed: it is recorded.
                assert!(result.is_err());
                continue;
            }
            let (found, created, pending) = result.unwrap();
            assert_eq!(found.unwrap().id, user.id);
            assert!(created);
            assert!(pending.is_none());
        }
    }

    #[tokio::test]
    async fn an_untrusted_email_collision_requests_proof_without_linking_or_creating_an_account() {
        use crate::domain::{
            client::ports::{MockClientRepository, MockRedirectUriRepository},
            common::services::tests::{create_test_realm_with_name, create_test_user},
            realm::ports::MockRealmRepository,
            user::ports::MockUserRepository,
        };
        use ferriskey_abyss::identity_provider::{
            IdentityProviderCreationConfig,
            broker::ports::{MockBrokerAuthSessionRepository, MockIdentityProviderLinkRepository},
            ports::MockIdentityProviderRepository,
        };
        for link_only in [false, true] {
            let realm = create_test_realm_with_name("test");
            let user = create_test_user(realm.id);
            let scope = RealmScope::from_realm(realm.clone());
            let provider = IdentityProvider::new(IdentityProviderCreationConfig {
                realm_id: realm.id,
                alias: "microsoft".into(),
                provider_id: "oidc".into(),
                enabled: true,
                display_name: None,
                first_broker_login_flow_alias: None,
                post_broker_login_flow_alias: None,
                store_token: false,
                add_read_token_role_on_create: false,
                trust_email: false,
                link_only,
                config: serde_json::from_value(serde_json::json!({})).unwrap(),
            });
            let provider = Unscoped::new(provider).in_realm(&scope).unwrap();
            let mut links = MockIdentityProviderLinkRepository::new();
            links
                .expect_get_by_provider_and_external_id()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            links.expect_create().never();
            let mut users = MockUserRepository::new();
            let found = user.clone();
            users.expect_get_by_email().returning(move |_, _| {
                let found = found.clone();
                Box::pin(async move { Ok(Some(found)) })
            });
            users.expect_create_user().never();
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let service = BrokerServiceImpl::new(
                Arc::new(MockRealmRepository::new()),
                Arc::new(MockIdentityProviderRepository::new()),
                Arc::new(MockBrokerAuthSessionRepository::new()),
                Arc::new(links),
                Arc::new(MockClientRepository::new()),
                Arc::new(MockRedirectUriRepository::new()),
                Arc::new(users),
                Arc::new(MockAuthSessionRepository::new()),
                Arc::new(NoOAuthRequests),
                Arc::new(MockLoginAdmissionPort::new()),
                FlowRecorder::new(sender),
            );
            let info = BrokeredUserInfo {
                subject: "tenant:subject".into(),
                email: user.email.clone(),
                email_verified: Some(true),
                ..Default::default()
            };
            let result = service
                .find_or_create_user(&scope, &provider, &info, None)
                .await;
            if link_only {
                assert!(matches!(result, Err(CoreError::LinkOnlyUserNotFound)));
            } else {
                let (found, created, pending) = result.unwrap();
                assert_eq!(found.unwrap().id, user.id);
                assert!(!created);
                let pending = pending.unwrap();
                assert_eq!(pending.user_id, user.id);
                assert_eq!(pending.external_id, info.subject);
                assert_eq!(pending.email, user.email.unwrap());
            }
        }
    }

    #[tokio::test]
    async fn a_new_untrusted_provider_identity_is_only_an_email_proof_intent() {
        use crate::domain::{
            client::ports::{MockClientRepository, MockRedirectUriRepository},
            common::services::tests::create_test_realm_with_name,
            realm::ports::MockRealmRepository,
            user::ports::MockUserRepository,
        };
        use ferriskey_abyss::identity_provider::{
            IdentityProviderCreationConfig,
            broker::ports::{MockBrokerAuthSessionRepository, MockIdentityProviderLinkRepository},
            ports::MockIdentityProviderRepository,
        };
        for (trust_email, email_verified, email, link_only) in [
            (true, None, Some("victim@example.test"), false),
            (true, Some(false), Some("victim@example.test"), false),
            (false, Some(true), Some("victim@example.test"), false),
            (false, None, None, false),
            (true, Some(true), None, false),
            (false, None, Some("victim@example.test"), true),
        ] {
            let realm = create_test_realm_with_name("test");
            let scope = RealmScope::from_realm(realm.clone());
            let provider = Unscoped::new(IdentityProvider::new(IdentityProviderCreationConfig {
                realm_id: realm.id,
                alias: "microsoft".into(),
                provider_id: "oidc".into(),
                enabled: true,
                display_name: None,
                first_broker_login_flow_alias: None,
                post_broker_login_flow_alias: None,
                store_token: true,
                add_read_token_role_on_create: false,
                trust_email,
                link_only,
                config: serde_json::from_value(serde_json::json!({})).unwrap(),
            }))
            .in_realm(&scope)
            .unwrap();
            let mut links = MockIdentityProviderLinkRepository::new();
            links
                .expect_get_by_provider_and_external_id()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            links.expect_create().never();
            let mut users = MockUserRepository::new();
            users
                .expect_get_by_email()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            users.expect_create_user().never();
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let service = BrokerServiceImpl::new(
                Arc::new(MockRealmRepository::new()),
                Arc::new(MockIdentityProviderRepository::new()),
                Arc::new(MockBrokerAuthSessionRepository::new()),
                Arc::new(links),
                Arc::new(MockClientRepository::new()),
                Arc::new(MockRedirectUriRepository::new()),
                Arc::new(users),
                Arc::new(MockAuthSessionRepository::new()),
                Arc::new(NoOAuthRequests),
                Arc::new(MockLoginAdmissionPort::new()),
                FlowRecorder::new(sender),
            );
            let info = BrokeredUserInfo {
                subject: "tenant:subject".into(),
                email: email.map(str::to_string),
                email_verified,
                ..Default::default()
            };
            let result = service
                .find_or_create_user(&scope, &provider, &info, Some("must-not-be-retained"))
                .await;
            if link_only {
                assert!(matches!(result, Err(CoreError::LinkOnlyUserNotFound)));
            } else if email.is_none() {
                assert!(matches!(result, Err(CoreError::InvalidRequest)));
            } else {
                let (user, created, intent) = result.unwrap();
                assert!(user.is_none());
                assert!(!created);
                let intent = intent.unwrap();
                assert!(!intent.user_id.is_nil());
                assert!(intent.registration_username.is_some());
                assert_eq!(intent.email, email.unwrap());
                assert_eq!(intent.external_id, info.subject);
                assert!(
                    !serde_json::to_string(&intent)
                        .unwrap()
                        .contains("must-not-be-retained")
                );
            }
        }
    }

    #[tokio::test]
    async fn a_new_provider_identity_with_a_throwaway_address_gets_no_account() {
        use crate::domain::{
            client::ports::{MockClientRepository, MockRedirectUriRepository},
            common::services::tests::create_test_realm_with_name,
            realm::ports::MockRealmRepository,
            user::ports::MockUserRepository,
        };
        use ferriskey_abyss::identity_provider::{
            IdentityProviderCreationConfig,
            broker::ports::{MockBrokerAuthSessionRepository, MockIdentityProviderLinkRepository},
            ports::MockIdentityProviderRepository,
        };
        // Trusted and verified would create the account at once; otherwise
        // it would become an email-proof intent. Neither may happen.
        for (trust_email, email_verified) in [(true, Some(true)), (false, None)] {
            let realm = create_test_realm_with_name("test");
            let scope = RealmScope::from_realm(realm.clone());
            let provider = Unscoped::new(IdentityProvider::new(IdentityProviderCreationConfig {
                realm_id: realm.id,
                alias: "github".into(),
                provider_id: "oidc".into(),
                enabled: true,
                display_name: None,
                first_broker_login_flow_alias: None,
                post_broker_login_flow_alias: None,
                store_token: false,
                add_read_token_role_on_create: false,
                trust_email,
                link_only: false,
                config: serde_json::from_value(serde_json::json!({})).unwrap(),
            }))
            .in_realm(&scope)
            .unwrap();
            let mut links = MockIdentityProviderLinkRepository::new();
            links
                .expect_get_by_provider_and_external_id()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            links.expect_create().never();
            let mut users = MockUserRepository::new();
            users
                .expect_get_by_email()
                .returning(|_, _| Box::pin(async { Ok(None) }));
            users.expect_create_user().never();
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let service = BrokerServiceImpl::new(
                Arc::new(MockRealmRepository::new()),
                Arc::new(MockIdentityProviderRepository::new()),
                Arc::new(MockBrokerAuthSessionRepository::new()),
                Arc::new(links),
                Arc::new(MockClientRepository::new()),
                Arc::new(MockRedirectUriRepository::new()),
                Arc::new(users),
                Arc::new(MockAuthSessionRepository::new()),
                Arc::new(NoOAuthRequests),
                Arc::new(MockLoginAdmissionPort::new()),
                FlowRecorder::new(sender),
            );
            let info = BrokeredUserInfo {
                subject: "subject".into(),
                email: Some("Someone@Mailinator.com".into()),
                email_verified,
                ..Default::default()
            };
            let result = service
                .find_or_create_user(&scope, &provider, &info, None)
                .await;
            assert!(
                matches!(result, Err(CoreError::DisposableEmailDomain)),
                "trust_email={trust_email}: {result:?}"
            );
        }
    }

    #[test]
    fn microsoft_link_identity_is_tenant_scoped_and_generic_subject_is_unchanged() {
        let first = user_info_for_provider(microsoft_claims(TENANT), Some(MICROSOFT_TENANT_ISSUER))
            .unwrap();
        let second = user_info_for_provider(
            microsoft_claims(PERSONAL_TENANT),
            Some(MICROSOFT_TENANT_ISSUER),
        )
        .unwrap();
        assert_ne!(first.subject, second.subject);
        assert_eq!(
            first.subject,
            format!("{TENANT}:{}", URL_SAFE_NO_PAD.encode("idp-user-1"))
        );
        let generic = user_info_for_provider(microsoft_claims(TENANT), Some(ISSUER)).unwrap();
        assert_eq!(generic.subject, "idp-user-1");
        assert!(
            user_info_for_provider(claims(serde_json::json!({})), Some(MICROSOFT_TENANT_ISSUER))
                .is_err()
        );
    }

    #[test]
    fn an_account_is_linked_by_email_only_when_every_side_vouches_for_it() {
        let cases = [
            (true, Some(true), true, true),
            (true, Some(true), false, false),
            (true, Some(false), true, false),
            (true, None, true, false),
            (false, Some(true), true, false),
        ];

        for (trust_email, upstream_verified, local_verified, expected) in cases {
            assert_eq!(
                may_link_by_email(trust_email, upstream_verified, local_verified),
                expected,
                "trust_email={trust_email} upstream={upstream_verified:?} local={local_verified}"
            );
        }
    }

    #[test]
    fn a_token_without_an_issuer_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(&key, "kid-1", claims_without("iss"));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_without_an_audience_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(&key, "kid-1", claims_without("aud"));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_without_a_subject_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(&key, "kid-1", claims_without("sub"));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_authorized_for_another_party_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(
            &key,
            "kid-1",
            claims(serde_json::json!({ "aud": [AUDIENCE, "other-app"], "azp": "other-app" })),
        );

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_authorized_for_this_client_is_accepted() {
        let key = idp_key("kid-1");
        let token = sign(
            &key,
            "kid-1",
            claims(serde_json::json!({ "aud": [AUDIENCE, "other-app"], "azp": AUDIENCE })),
        );

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn a_well_formed_id_token_is_accepted() {
        let key = idp_key("kid-1");
        let token = sign(&key, "kid-1", claims(serde_json::json!({})));

        let verified =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"))
                .expect("a token signed by the advertised key must verify");

        assert_eq!(verified["sub"], "idp-user-1");
    }

    #[test]
    fn a_token_signed_by_another_key_is_refused() {
        let key = idp_key("kid-1");
        let impostor = idp_key("kid-1");
        let token = sign(&impostor, "kid-1", claims(serde_json::json!({})));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_from_another_issuer_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(
            &key,
            "kid-1",
            claims(serde_json::json!({ "iss": "https://evil.example.com" })),
        );

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_for_another_audience_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(
            &key,
            "kid-1",
            claims(serde_json::json!({ "aud": "someone-else" })),
        );

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn an_expired_token_is_refused() {
        let key = idp_key("kid-1");
        let expired = (Utc::now() - Duration::hours(1)).timestamp();
        let token = sign(&key, "kid-1", claims(serde_json::json!({ "exp": expired })));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_replayed_nonce_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(
            &key,
            "kid-1",
            claims(serde_json::json!({ "nonce": "a-different-login" })),
        );

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn a_token_naming_an_unknown_key_is_refused() {
        let key = idp_key("kid-1");
        let token = sign(&key, "kid-unknown", claims(serde_json::json!({})));

        let result =
            verify_id_token_against_jwks(&token, &key.jwks, ISSUER, AUDIENCE, Some("the-nonce"));

        assert!(matches!(result, Err(CoreError::InvalidIdToken)));
    }

    #[test]
    fn evaluate_redirect_uri_returns_not_found_when_allowed_list_is_empty() {
        let result = evaluate_redirect_uri(&[], "https://app.example/cb");

        assert!(matches!(result, Err(CoreError::RedirectUriNotFound)));
    }

    #[test]
    fn evaluate_redirect_uri_returns_invalid_when_no_entries_match() {
        let allowed = vec!["https://other.example/cb".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://app.example/cb");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_accepts_exact_match() {
        let allowed = vec!["https://app.example/cb".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://app.example/cb");

        assert!(result.is_ok());
    }

    #[test]
    fn evaluate_redirect_uri_accepts_anchored_regex_match() {
        let allowed = vec!["^https://app\\.example/.*$".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://app.example/cb");

        assert!(result.is_ok());
    }

    #[test]
    fn evaluate_redirect_uri_rejects_catch_all_pattern() {
        let allowed = vec!["^/*".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://attacker.example/steal");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_rejects_uri_merely_containing_a_registered_one() {
        let allowed = vec!["https://app.example/cb".to_string()];

        let result = evaluate_redirect_uri(
            &allowed,
            "https://attacker.example/?next=https://app.example/cb",
        );

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_does_not_treat_dots_in_a_literal_uri_as_wildcards() {
        let allowed = vec!["https://app.example/cb".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://appXexample/cb");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_ignores_an_unanchored_pattern() {
        let allowed = vec!["https://app\\.example/.*".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://app.example/cb");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_rejects_an_anchored_pattern_matching_the_empty_string() {
        let allowed = vec!["^.*$".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://attacker.example/steal");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    #[test]
    fn evaluate_redirect_uri_anchors_each_branch_of_an_alternation() {
        let allowed = vec!["^https://app\\.example/cb|attacker$".to_string()];

        let result = evaluate_redirect_uri(&allowed, "https://evil.example/attacker");

        assert!(matches!(result, Err(CoreError::InvalidRedirectUri)));
    }

    use crate::domain::authentication::entities::AuthSession;
    use crate::domain::authentication::ports::{MockAuthSessionRepository, MockLoginAdmissionPort};
    use crate::domain::realm::entities::Unscoped;

    fn scope_and_session() -> (RealmScope, AuthSession) {
        let realm = crate::domain::common::services::tests::create_test_realm_with_name("realm");
        let session = AuthSession::new(AuthSessionParams {
            realm_id: realm.id,
            client_id: Uuid::new_v4(),
            protocol: AuthProtocol::OpenIdConnect,
            redirect_uri: "https://app.example/callback".to_string(),
            response_type: Some("code".to_string()),
            scope: Some("openid".to_string()),
            state: None,
            nonce: None,
            user_id: None,
            code: None,
            authenticated: false,
            webauthn_challenge: None,
            webauthn_challenge_issued_at: None,
            compass_flow_id: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt_consent: false,
            issuer: None,
            resource: None,
            max_age: None,
            acr_values: None,
            acr_essential: false,
        });
        (RealmScope::from_realm(realm), session)
    }

    fn consenting() -> MockLoginAdmissionPort {
        let mut admission = MockLoginAdmissionPort::new();
        admission.expect_admit().times(1).returning(|_| {
            Box::pin(async {
                Ok(LoginAdmission::ConsentRequired {
                    redirect_url: "https://app.example/consent?consent_token=t".to_string(),
                })
            })
        });
        admission
    }

    fn admitting() -> MockLoginAdmissionPort {
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .times(1)
            .returning(|_| Box::pin(async { Ok(LoginAdmission::Proceed) }));
        admission
    }

    #[tokio::test]
    async fn a_brokered_login_that_needs_consent_gets_no_code_on_an_existing_session() {
        let (scope, session) = scope_and_session();
        let session_id = session.id;
        let mut sessions = MockAuthSessionRepository::new();
        let found = session.clone();
        sessions.expect_get_by_session_code().returning(move |_| {
            let found = found.clone();
            Box::pin(async move { Ok(Unscoped::new(found)) })
        });
        sessions
            .expect_record_verified_factor()
            .returning(|_, _| Box::pin(async { Ok(()) }));
        sessions.expect_update_code().never();
        sessions.expect_update_user_id().never();

        let issue = issue_login_code(
            &sessions,
            &consenting(),
            &scope,
            Uuid::new_v4(),
            CodeTarget::Existing(session_id),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await
        .expect("consent is not an error");

        assert_eq!(
            issue,
            CodeIssue::ConsentRequired {
                redirect_url: "https://app.example/consent?consent_token=t".to_string(),
                browser_session_id: None,
            }
        );
    }

    #[tokio::test]
    async fn a_brokered_login_with_required_actions_binds_identity_without_issuing_code() {
        let (scope, session) = scope_and_session();
        let session_id = session.id;
        let user_id = Uuid::new_v4();
        let mut sessions = MockAuthSessionRepository::new();
        let found = session.clone();
        sessions.expect_get_by_session_code().returning(move |_| {
            let found = found.clone();
            Box::pin(async move { Ok(Unscoped::new(found)) })
        });
        sessions
            .expect_record_verified_factor()
            .returning(|_, _| Box::pin(async { Ok(()) }));
        sessions.expect_update_code().never();
        sessions
            .expect_update_user_id()
            .withf(move |id, user| *id == session_id && *user == user_id)
            .times(1)
            .returning(move |_, _| {
                let session = session.clone();
                Box::pin(async move { Ok(session) })
            });
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .withf(|input| input.primary_authentication)
            .times(1)
            .returning(|_| {
                Box::pin(async {
                    Ok(LoginAdmission::ActionsRequired {
                        required_actions: vec![RequiredAction::VerifyEmail],
                        second_factor_pending: false,
                    })
                })
            });
        let issue = issue_login_code(
            &sessions,
            &admission,
            &scope,
            user_id,
            CodeTarget::Existing(session_id),
            "https://app.example",
            "must-not-issue",
            None,
            None,
        )
        .await
        .expect("required actions continue the login");
        assert_eq!(
            issue,
            CodeIssue::ActionsRequired {
                required_actions: vec![RequiredAction::VerifyEmail],
                second_factor_pending: false,
                browser_session_id: session_id,
            }
        );
    }

    #[tokio::test]
    async fn an_admitted_brokered_login_stamps_the_code_on_the_existing_session() {
        let (scope, session) = scope_and_session();
        let stored = session.clone();
        let session_id = session.id;
        let user_id = Uuid::new_v4();
        let mut sessions = MockAuthSessionRepository::new();
        let found = session.clone();
        sessions.expect_get_by_session_code().returning(move |_| {
            let found = found.clone();
            Box::pin(async move { Ok(Unscoped::new(found)) })
        });
        sessions
            .expect_record_verified_factor()
            .withf(move |id, verified| {
                *id == session_id
                    && verified.user_id == user_id
                    && verified.factor.factor == AuthenticationFactor::IdentityProvider
            })
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));
        sessions
            .expect_update_user_id()
            .withf(move |id, user| *id == session_id && *user == user_id)
            .times(1)
            .returning({
                let stored = stored.clone();
                move |_, _| {
                    let stored = stored.clone();
                    Box::pin(async move { Ok(stored) })
                }
            });
        sessions
            .expect_update_code()
            .withf(move |id, code| *id == session_id && code == "the-code")
            .times(1)
            .returning({
                let stored = stored.clone();
                move |_, _| {
                    let stored = stored.clone();
                    Box::pin(async move { Ok(stored) })
                }
            });

        let issue = issue_login_code(
            &sessions,
            &admitting(),
            &scope,
            user_id,
            CodeTarget::Existing(session_id),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await
        .expect("an admitted login gets its code");

        assert_eq!(issue, CodeIssue::Issued);
    }

    #[tokio::test]
    async fn a_brokered_login_that_needs_consent_opens_a_session_without_a_code_and_names_it() {
        let (scope, session) = scope_and_session();
        let stored = session.clone();
        let session_id = session.id;
        let mut sessions = MockAuthSessionRepository::new();
        sessions
            .expect_create()
            .withf(|created| created.code.is_none())
            .times(1)
            .returning({
                let stored = stored.clone();
                move |_| {
                    let stored = stored.clone();
                    Box::pin(async move { Ok(stored) })
                }
            });
        sessions.expect_update_code().never();

        let issue = issue_login_code(
            &sessions,
            &consenting(),
            &scope,
            Uuid::new_v4(),
            CodeTarget::New(Box::new(session)),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await
        .expect("consent is not an error");

        assert_eq!(
            issue,
            CodeIssue::ConsentRequired {
                redirect_url: "https://app.example/consent?consent_token=t".to_string(),
                browser_session_id: Some(session_id),
            }
        );
    }

    #[tokio::test]
    async fn an_admitted_brokered_login_stamps_the_code_on_the_session_it_opened() {
        let (scope, session) = scope_and_session();
        let stored = session.clone();
        let session_id = session.id;
        let mut sessions = MockAuthSessionRepository::new();
        sessions.expect_create().times(1).returning({
            let stored = stored.clone();
            move |_| {
                let stored = stored.clone();
                Box::pin(async move { Ok(stored) })
            }
        });
        sessions
            .expect_update_code()
            .withf(move |id, code| *id == session_id && code == "the-code")
            .times(1)
            .returning({
                let stored = stored.clone();
                move |_, _| {
                    let stored = stored.clone();
                    Box::pin(async move { Ok(stored) })
                }
            });

        let issue = issue_login_code(
            &sessions,
            &admitting(),
            &scope,
            Uuid::new_v4(),
            CodeTarget::New(Box::new(session)),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await
        .expect("an admitted login gets its code");

        assert_eq!(issue, CodeIssue::Issued);
    }

    #[tokio::test]
    async fn a_refusal_by_the_admission_leaves_the_brokered_session_without_a_code() {
        let (scope, session) = scope_and_session();
        let stored = session.clone();
        let mut sessions = MockAuthSessionRepository::new();
        sessions.expect_create().returning({
            let stored = stored.clone();
            move |_| {
                let stored = stored.clone();
                Box::pin(async move { Ok(stored) })
            }
        });
        sessions.expect_update_code().never();
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .returning(|_| Box::pin(async { Err(CoreError::Forbidden("maintenance".into())) }));

        let result = issue_login_code(
            &sessions,
            &admission,
            &scope,
            Uuid::new_v4(),
            CodeTarget::New(Box::new(session)),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await;

        assert!(matches!(result, Err(CoreError::Forbidden(_))));
    }

    fn login_input(session: &AuthSession) -> BrokerLoginInput {
        BrokerLoginInput {
            realm_name: "realm".to_string(),
            alias: "google".to_string(),
            client_id: "my-spa".to_string(),
            redirect_uri: session.redirect_uri.clone(),
            response_type: "code".to_string(),
            scope: None,
            state: session.state.clone(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            cookie_session_id: Some(session.id),
            base_url: "https://auth.example".to_string(),
        }
    }

    fn sessions_holding(session: &AuthSession) -> MockAuthSessionRepository {
        let mut sessions = MockAuthSessionRepository::new();
        let found = session.clone();
        sessions.expect_get_by_session_code().returning(move |_| {
            let found = found.clone();
            Box::pin(async move { Ok(Unscoped::new(found)) })
        });
        sessions
    }

    fn sessions_never_read() -> MockAuthSessionRepository {
        let mut sessions = MockAuthSessionRepository::new();
        sessions.expect_get_by_session_code().never();
        sessions
    }

    #[test]
    fn a_session_opened_for_the_same_login_is_continued() {
        let (_, mut session) = scope_and_session();
        session.state = Some("abc".to_string());
        let input = login_input(&session);

        assert!(session_continues_login(
            &session,
            session.client_id,
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn a_session_opened_by_another_client_is_not_continued() {
        let (_, session) = scope_and_session();
        let input = login_input(&session);

        assert!(!session_continues_login(
            &session,
            Uuid::new_v4(),
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn a_session_opened_for_another_redirect_uri_is_not_continued() {
        let (_, session) = scope_and_session();
        let mut input = login_input(&session);
        input.redirect_uri = "https://elsewhere.example/callback".to_string();

        assert!(!session_continues_login(
            &session,
            session.client_id,
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn a_session_opened_for_another_state_is_not_continued() {
        let (_, mut session) = scope_and_session();
        session.state = Some("abc".to_string());
        let mut input = login_input(&session);
        input.state = Some("xyz".to_string());

        assert!(!session_continues_login(
            &session,
            session.client_id,
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn an_empty_state_matches_a_session_opened_without_one() {
        let (_, session) = scope_and_session();
        let mut input = login_input(&session);
        input.state = Some(String::new());

        assert!(session_continues_login(
            &session,
            session.client_id,
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn a_session_that_already_holds_a_code_is_not_continued() {
        let (_, mut session) = scope_and_session();
        session.code = Some("issued".to_string());
        let input = login_input(&session);

        assert!(!session_continues_login(
            &session,
            session.client_id,
            &input,
            Utc::now()
        ));
    }

    #[test]
    fn an_expired_session_is_not_continued() {
        let (_, session) = scope_and_session();
        let input = login_input(&session);

        assert!(!session_continues_login(
            &session,
            session.client_id,
            &input,
            session.expires_at + Duration::seconds(1)
        ));
    }

    #[tokio::test]
    async fn the_session_of_the_cookie_is_resumed_when_it_continues_the_login() {
        let (scope, session) = scope_and_session();
        let input = login_input(&session);
        let sessions = sessions_holding(&session);

        let resumed = resumable_session(&sessions, &scope, session.client_id, &input)
            .await
            .expect("lookup succeeds");

        assert_eq!(resumed.map(|resumed| resumed.id), Some(session.id));
    }

    #[tokio::test]
    async fn no_session_is_looked_up_without_a_cookie() {
        let (scope, session) = scope_and_session();
        let mut input = login_input(&session);
        input.cookie_session_id = None;

        let resumed = resumable_session(&sessions_never_read(), &scope, session.client_id, &input)
            .await
            .expect("lookup succeeds");

        assert!(resumed.is_none());
    }

    #[tokio::test]
    async fn the_cookie_is_ignored_when_the_request_brings_its_own_challenge() {
        let (scope, session) = scope_and_session();
        let mut input = login_input(&session);
        input.code_challenge = Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string());

        let resumed = resumable_session(&sessions_never_read(), &scope, session.client_id, &input)
            .await
            .expect("lookup succeeds");

        assert!(resumed.is_none());
    }

    #[tokio::test]
    async fn a_cookie_naming_no_session_resumes_nothing() {
        let (scope, session) = scope_and_session();
        let input = login_input(&session);
        let mut sessions = MockAuthSessionRepository::new();
        sessions
            .expect_get_by_session_code()
            .returning(|_| Box::pin(async { Err(AuthenticationError::NotFound) }));

        let resumed = resumable_session(&sessions, &scope, session.client_id, &input)
            .await
            .expect("an unknown session is not an error");

        assert!(resumed.is_none());
    }

    #[tokio::test]
    async fn the_session_of_another_realm_is_not_resumed() {
        let (scope, mut session) = scope_and_session();
        session.realm_id = crate::domain::realm::entities::RealmId::new(Uuid::new_v4());
        let input = login_input(&session);
        let sessions = sessions_holding(&session);

        let resumed = resumable_session(&sessions, &scope, session.client_id, &input)
            .await
            .expect("lookup succeeds");

        assert!(resumed.is_none());
    }

    #[tokio::test]
    async fn a_failing_lookup_is_reported_not_swallowed() {
        let (scope, session) = scope_and_session();
        let input = login_input(&session);
        let mut sessions = MockAuthSessionRepository::new();
        sessions
            .expect_get_by_session_code()
            .returning(|_| Box::pin(async { Err(AuthenticationError::InternalServerError) }));

        let resumed = resumable_session(&sessions, &scope, session.client_id, &input).await;

        assert!(resumed.is_err());
    }

    #[tokio::test]
    async fn a_resumed_session_that_has_expired_gets_no_code() {
        let (scope, mut session) = scope_and_session();
        session.expires_at = Utc::now() - Duration::seconds(1);
        let session_id = session.id;
        let mut sessions = sessions_holding(&session);
        sessions.expect_update_code().never();
        sessions.expect_update_user_id().never();
        let mut admission = MockLoginAdmissionPort::new();
        admission.expect_admit().never();

        let result = issue_login_code(
            &sessions,
            &admission,
            &scope,
            Uuid::new_v4(),
            CodeTarget::Existing(session_id),
            "https://app.example",
            "the-code",
            None,
            None,
        )
        .await;

        assert!(matches!(result, Err(CoreError::SessionExpired)));
    }

    #[test]
    fn a_broker_session_ends_with_the_session_it_resumes() {
        let (_, mut session) = scope_and_session();
        let now = Utc::now();
        session.expires_at = now + Duration::minutes(1);

        assert_eq!(
            broker_session_expiry(Some(&session), now),
            session.expires_at
        );
    }

    #[test]
    fn a_broker_session_keeps_its_own_lifetime_when_the_resumed_one_lasts_longer() {
        let (_, mut session) = scope_and_session();
        let now = Utc::now();
        session.expires_at = now + Duration::hours(1);

        assert_eq!(
            broker_session_expiry(Some(&session), now),
            now + Duration::minutes(10)
        );
    }

    #[test]
    fn a_broker_session_on_its_own_lives_ten_minutes() {
        let now = Utc::now();

        assert_eq!(
            broker_session_expiry(None, now),
            now + Duration::minutes(10)
        );
    }

    enum EmailTrust {
        Trusted,
        Untrusted,
    }

    fn trusted_github_idp(scope: &RealmScope) -> Scoped<IdentityProvider> {
        build_github_idp(scope, EmailTrust::Trusted)
    }

    fn untrusted_github_idp(scope: &RealmScope) -> Scoped<IdentityProvider> {
        build_github_idp(scope, EmailTrust::Untrusted)
    }

    fn build_github_idp(scope: &RealmScope, trust: EmailTrust) -> Scoped<IdentityProvider> {
        use crate::domain::abyss::identity_provider::{
            IdentityProviderConfig, IdentityProviderCreationConfig,
        };

        let provider = IdentityProvider::new(IdentityProviderCreationConfig {
            realm_id: scope.id(),
            alias: "github".to_string(),
            provider_id: "github".to_string(),
            enabled: true,
            display_name: Some("GitHub".to_string()),
            first_broker_login_flow_alias: None,
            post_broker_login_flow_alias: None,
            store_token: false,
            add_read_token_role_on_create: false,
            trust_email: matches!(trust, EmailTrust::Trusted),
            link_only: false,
            config: IdentityProviderConfig {
                client_id: Some("gh-client".to_string()),
                client_secret: None,
                extra: serde_json::json!({}),
            },
        });

        Unscoped::new(provider).in_realm(scope).unwrap()
    }

    #[test]
    fn plan_linked_email_update_decisions() {
        use crate::domain::common::services::tests::create_test_user_with_realm;

        let (scope, _) = scope_and_session();
        let trusted = trusted_github_idp(&scope);
        let untrusted = untrusted_github_idp(&scope);

        let mut user = create_test_user_with_realm(scope.realm());
        user.email = Some("octocat@github.com".to_string());
        user.email_verified = false;

        let verified_info = BrokeredUserInfo {
            subject: "42".to_string(),
            email: Some("Octocat@GitHub.com".to_string()),
            email_verified: Some(true),
            ..Default::default()
        };

        assert_eq!(
            plan_linked_email_update(&user, trusted.get(), &verified_info),
            Some(EmailReconciliation::VerifyMatching {
                email: "octocat@github.com".to_string(),
            })
        );
        assert_eq!(
            plan_linked_email_update(&user, untrusted.get(), &verified_info),
            None
        );

        user.email = None;
        assert_eq!(
            plan_linked_email_update(&user, trusted.get(), &verified_info),
            Some(EmailReconciliation::BackfillMissing {
                email: "Octocat@GitHub.com".to_string(),
                verified: true,
            })
        );
        assert_eq!(
            plan_linked_email_update(&user, untrusted.get(), &verified_info),
            None
        );
    }

    #[tokio::test]
    async fn a_linked_user_with_matching_unverified_email_is_marked_verified_when_idp_vouches() {
        use crate::domain::common::services::tests::create_test_user_with_realm;
        use crate::domain::user::ports::MockUserRepository;

        let (scope, _) = scope_and_session();
        let idp = trusted_github_idp(&scope);
        let mut user = create_test_user_with_realm(scope.realm());
        user.email = Some("octocat@github.com".to_string());
        user.email_verified = false;
        user.enabled = true;
        user.firstname = Some("Stale".to_string());
        user.lastname = Some("Snapshot".to_string());
        let scoped_user = Unscoped::new(user).in_realm(&scope).unwrap();

        let mut users = MockUserRepository::new();
        users.expect_update_user().never();
        users
            .expect_reconcile_email()
            .withf(|_, req| {
                *req == EmailReconciliation::VerifyMatching {
                    email: "octocat@github.com".to_string(),
                }
            })
            .times(1)
            .returning(|target, _| {
                let mut live = target.get().clone();
                live.email_verified = true;
                live.enabled = false;
                live.firstname = Some("Concurrent".to_string());
                live.lastname = Some("Edit".to_string());
                Box::pin(async move { Ok(live) })
            });

        let info = BrokeredUserInfo {
            subject: "42".to_string(),
            email: Some("Octocat@GitHub.com".to_string()),
            email_verified: Some(true),
            ..Default::default()
        };

        let reconciled = reconcile_linked_user_email(&users, &idp, scoped_user, &info)
            .await
            .unwrap();

        assert!(reconciled.email_verified);
        assert_eq!(reconciled.email.as_deref(), Some("octocat@github.com"));
        assert!(!reconciled.enabled);
        assert_eq!(reconciled.firstname.as_deref(), Some("Concurrent"));
        assert_eq!(reconciled.lastname.as_deref(), Some("Edit"));
    }

    #[tokio::test]
    async fn a_linked_user_missing_email_receives_verified_upstream_email_when_unclaimed() {
        use crate::domain::common::services::tests::create_test_user_with_realm;
        use crate::domain::user::ports::MockUserRepository;

        let (scope, _) = scope_and_session();
        let idp = trusted_github_idp(&scope);
        let mut user = create_test_user_with_realm(scope.realm());
        user.email = None;
        user.email_verified = false;
        let scoped_user = Unscoped::new(user).in_realm(&scope).unwrap();

        let mut users = MockUserRepository::new();
        users.expect_update_user().never();
        users
            .expect_get_by_email()
            .withf(|email, _| email == "octocat@github.com")
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(None) }));
        users
            .expect_reconcile_email()
            .withf(|_, req| {
                *req == EmailReconciliation::BackfillMissing {
                    email: "octocat@github.com".to_string(),
                    verified: true,
                }
            })
            .times(1)
            .returning(|target, _| {
                let mut updated = target.get().clone();
                updated.email = Some("octocat@github.com".to_string());
                updated.email_verified = true;
                Box::pin(async move { Ok(updated) })
            });

        let info = BrokeredUserInfo {
            subject: "42".to_string(),
            email: Some("octocat@github.com".to_string()),
            email_verified: Some(true),
            ..Default::default()
        };

        let reconciled = reconcile_linked_user_email(&users, &idp, scoped_user, &info)
            .await
            .unwrap();

        assert!(reconciled.email_verified);
        assert_eq!(reconciled.email.as_deref(), Some("octocat@github.com"));
    }

    #[tokio::test]
    async fn a_linked_user_is_untouched_when_provider_does_not_trust_email_or_email_differs() {
        use crate::domain::common::services::tests::create_test_user_with_realm;
        use crate::domain::user::ports::MockUserRepository;

        let (scope, _) = scope_and_session();
        let untrusted_idp = untrusted_github_idp(&scope);
        let trusted_idp = trusted_github_idp(&scope);

        let mut user = create_test_user_with_realm(scope.realm());
        user.email = Some("octocat@github.com".to_string());
        user.email_verified = false;

        let mut users = MockUserRepository::new();
        users.expect_update_user().never();
        users.expect_reconcile_email().never();
        users.expect_get_by_email().never();

        let same_email_info = BrokeredUserInfo {
            subject: "42".to_string(),
            email: Some("octocat@github.com".to_string()),
            email_verified: Some(true),
            ..Default::default()
        };

        let reconciled = reconcile_linked_user_email(
            &users,
            &untrusted_idp,
            Unscoped::new(user.clone()).in_realm(&scope).unwrap(),
            &same_email_info,
        )
        .await
        .unwrap();
        assert!(!reconciled.email_verified);

        let mut missing_email_user = user.clone();
        missing_email_user.email = None;
        let reconciled = reconcile_linked_user_email(
            &users,
            &untrusted_idp,
            Unscoped::new(missing_email_user).in_realm(&scope).unwrap(),
            &same_email_info,
        )
        .await
        .unwrap();
        assert!(reconciled.email.is_none());
        assert!(!reconciled.email_verified);

        let different_email_info = BrokeredUserInfo {
            subject: "42".to_string(),
            email: Some("other@github.com".to_string()),
            email_verified: Some(true),
            ..Default::default()
        };

        let reconciled = reconcile_linked_user_email(
            &users,
            &trusted_idp,
            Unscoped::new(user).in_realm(&scope).unwrap(),
            &different_email_info,
        )
        .await
        .unwrap();
        assert!(!reconciled.email_verified);
    }
}
