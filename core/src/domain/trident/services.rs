use base64::Engine as _;
use ferriskey_domain::authentication::evidence::{AuthenticationEvidence, AuthenticationProof};
use ferriskey_domain::common::email_domains::EmailDomainPolicy;
use ferriskey_domain::common::email_limits::{EmailSendLimits, recipient_hash_hex};
use sha2::Digest as _;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::{DateTime, Duration, Utc};
use ferriskey_compass::{
    entities::{FlowId, FlowStepName},
    recorder::FlowRecorder,
    value_objects::StepOutcome,
};
use ferriskey_domain::elevation::entities::ElevationId;
use ferriskey_domain::elevation::ports::ElevationRepository;
use ferriskey_domain::elevation::{self, Claim};
use ferriskey_domain::generate_uuid_v7;
use ferriskey_domain::realm::RealmSetting;
use futures::future::try_join_all;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha1::Sha1;
use tracing::{debug, error, warn};
use uuid::Uuid;
use webauthn_rs::prelude::*;
use webauthn_rs_proto::{ResidentKeyRequirement, UserVerificationPolicy};

use crate::{
    domain::{
        authentication::{
            assurance::{AcrLoaMap, AuthenticationFactor, VerifiedFactor},
            entities::{AuthCompletion, AuthSession, AuthenticationError, WebAuthnChallenge},
            ports::{
                AdmitLoginInput, AuthSessionRepository, LoginAdmission, LoginAdmissionPort,
                OpenedSsoSession, PasskeyRule, SsoSessionPort,
            },
            services::format_auth_completion,
            value_objects::Identity,
        },
        common::{
            email::EmailPort, entities::app_errors::CoreError, generate_random_string,
            generate_random_token,
        },
        credential::{
            entities::{Credential, CredentialData, CredentialType},
            ports::CredentialRepository,
        },
        crypto::HasherRepository,
        email_template::{
            entities::{insert_request_variables, interpolate_variables, template_subject},
            ports::{EmailTemplateRepository, TemplateRenderer},
        },
        password_policy::{
            entity::PasswordPolicy, repository::PasswordPolicyRepository,
            service::violations_to_core_error, validator,
        },
        realm::{
            entities::{RealmId, RealmScope, Scoped, Unscoped, UnscopedOption},
            ports::{RealmRepository, SmtpConfigRepository},
        },
        seawatch::{
            entities::{EventStatus, SecurityEvent, SecurityEventType},
            ports::SecurityEventRepository,
        },
        session::ports::TokenRevocationPort,
        trident::{
            entities::{MfaRecoveryCode, PasswordResetToken, TotpSecret},
            mfa_policy::{PendingAuthStep, pending_auth_step},
            ports::{
                BurnRecoveryCodeInput, BurnRecoveryCodeOutput, ChallengeOtpInput,
                ChallengeOtpOutput, CompletePasswordResetInput, CompletePasswordResetOutput,
                GenerateRecoveryCodeInput, GenerateRecoveryCodeOutput, LoginProgress,
                MagicLinkInput, MagicLinkRepository, OtpEnrollmentRepository,
                PasskeyAuthenticateInput, PasskeyAuthenticateOutput, PasskeyRequestOptionsInput,
                PasswordResetTokenRepository, RecoveryCodeFormatter, RecoveryCodeRepository,
                RequestPasswordResetInput, SetupOtpInput, SetupOtpOutput, TridentService,
                UpdatePasswordInput, VerifyMagicLinkInput, VerifyMagicLinkOutput, VerifyOtpInput,
                VerifyOtpOutput, VerifyResetTokenInput, WebAuthnPublicKeyAuthenticateInput,
                WebAuthnPublicKeyAuthenticateOutput, WebAuthnPublicKeyCreateOptionsInput,
                WebAuthnPublicKeyCreateOptionsOutput, WebAuthnPublicKeyRequestOptionsInput,
                WebAuthnPublicKeyRequestOptionsOutput, WebAuthnRpInfo,
                WebAuthnValidatePublicKeyInput, WebAuthnValidatePublicKeyOutput,
            },
        },
        user::{
            entities::{RequiredAction, RequiredActionError, User},
            ports::{UserRepository, UserRequiredActionRepository, UserRoleRepository},
        },
        webhook::{
            entities::{webhook_payload::WebhookPayload, webhook_trigger::WebhookTrigger},
            ports::WebhookRepository,
        },
    },
    infrastructure::recovery_code::formatters::{
        B32Split4RecoveryCodeFormatter, RecoveryCodeFormat,
    },
};

type HmacSha1 = Hmac<Sha1>;

pub(crate) struct PreparedMagicLink {
    scope: RealmScope,
    settings: RealmSetting,
    normalized_email: String,
}

/// How long a candidate TOTP secret handed out by `setup_otp` stays claimable by
/// `verify_otp`. Short enough that an abandoned enrolment is not left standing as a
/// second, silently-valid factor.
const OTP_ENROLLMENT_TTL_MINUTES: i64 = 5;

/// How long a WebAuthn registration challenge stays usable. The challenge was already
/// stamped with `webauthn_challenge_issued_at` but nothing ever read it back.
const WEBAUTHN_CHALLENGE_TTL_MINUTES: i64 = 5;

/// The login a step belongs to, and whether its second factor was answered.
struct LoginStep<'a> {
    session_code: &'a str,
    webapp_base_url: &'a str,
    second_factor_verified: bool,
}

#[derive(Debug)]
pub(crate) enum LoginFinish {
    Completed {
        login_url: String,
        sso_session: OpenedSsoSession,
    },
    ConsentRequired {
        redirect_url: String,
    },
}

impl LoginFinish {
    fn into_parts(self) -> (String, Option<OpenedSsoSession>) {
        match self {
            LoginFinish::Completed {
                login_url,
                sso_session,
            } => (login_url, Some(sso_session)),
            LoginFinish::ConsentRequired { redirect_url } => (redirect_url, None),
        }
    }
}

fn login_url_from(completion: AuthCompletion) -> Result<String, CoreError> {
    completion.into_redirect_url().ok_or_else(|| {
        error!("this login step can only hand back a redirect url, not a form post");

        CoreError::ServiceUnavailable(
            "this login step cannot deliver the requested response".to_string(),
        )
    })
}

pub(crate) fn generate_secret() -> Result<TotpSecret, CoreError> {
    let mut bytes = [0u8; 20];
    rand::rng().fill(&mut bytes[..]);

    let base32 = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &bytes);

    Ok(TotpSecret::from_base32(&base32))
}

pub(crate) fn generate_otpauth_uri(issuer: &str, user_email: &str, secret: &TotpSecret) -> String {
    let encoded_secret = secret.base32_encoded();

    let issuer_encoded = urlencoding::encode(issuer);
    let label_encoded = urlencoding::encode(user_email);

    format!(
        "otpauth://totp/{label_encoded}?secret={encoded_secret}&issuer={issuer_encoded}&algorithm=SHA1&digits=6&period=30"
    )
}

fn generate_totp_code(secret: &[u8], counter: u64, digits: u32) -> Result<u32, CoreError> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| CoreError::InternalServerError)?;

    let mut counter_bytes = [0u8; 8];

    counter_bytes.copy_from_slice(&counter.to_be_bytes());

    mac.update(&counter_bytes);

    let hmac_result = mac.finalize().into_bytes();

    let offset = (hmac_result[19] & 0x0f) as usize;
    let code = ((hmac_result[offset] as u32 & 0x7f) << 24)
        | ((hmac_result[offset + 1] as u32) << 16)
        | ((hmac_result[offset + 2] as u32) << 8)
        | (hmac_result[offset + 3] as u32);

    Ok(code % 10u32.pow(digits))
}

pub(crate) fn verify(secret: &TotpSecret, code: &str) -> Result<bool, CoreError> {
    let Ok(expected_code) = code.parse::<u32>() else {
        error!("failed to parse code: {}", code);
        return Ok(false);
    };

    let Ok(secret_bytes) = secret.to_bytes() else {
        error!("failed to convert secret to bytes");
        return Ok(false);
    };

    let time_step = 30;
    let digits = 6;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before UNIX_EPOCH")
        .as_secs();

    let counter = now / time_step;

    let counters_to_check = [counter.saturating_sub(1), counter, counter + 1];

    for &check_counter in counters_to_check.iter() {
        let generated = generate_totp_code(&secret_bytes, check_counter, digits)?;

        if generated == expected_code {
            return Ok(true);
        }
    }

    Ok(false)
}

fn format_code(code: &MfaRecoveryCode, format: RecoveryCodeFormat) -> String {
    match format {
        RecoveryCodeFormat::B32Split4 => B32Split4RecoveryCodeFormatter::format(code),
    }
}

fn decode_string(code: String, format: RecoveryCodeFormat) -> Result<MfaRecoveryCode, CoreError> {
    match format {
        RecoveryCodeFormat::B32Split4 => B32Split4RecoveryCodeFormatter::decode(code),
    }
}

pub(crate) fn build_webauthn_client(rp_info: WebAuthnRpInfo) -> Result<Webauthn, CoreError> {
    build_webauthn_client_for(rp_info, None)
}

/// With `related_origin`, the client also accepts assertions made on that
/// origin: a WebAuthn related origin request, which the browser allows only
/// when this server's `/.well-known/webauthn` lists the origin.
fn build_webauthn_client_for(
    rp_info: WebAuthnRpInfo,
    related_origin: Option<&str>,
) -> Result<Webauthn, CoreError> {
    let rp_url = Url::parse(&rp_info.allowed_origin).map_err(|e| {
        error!("Failed to parse server_host as URL: {e}");
        CoreError::InternalServerError
    })?;

    let mut builder = WebauthnBuilder::new(&rp_info.rp_id, &rp_url).map_err(|e| {
        error!("Failed to build Webauthn client: {e:?}");
        CoreError::InternalServerError
    })?;
    if let Some(origin) = related_origin {
        let origin = Url::parse(origin).map_err(|e| {
            error!("Failed to parse the related origin as URL: {e}");
            CoreError::InternalServerError
        })?;
        builder = builder.append_allowed_origin(&origin);
    }
    builder.build().map_err(|e| {
        error!("Failed to build Webauthn client: {e:?}");
        CoreError::InternalServerError
    })
}

/// Ask the browser for a credential that can be used without typing a username.
/// webauthn-rs already enforces user verification in the registration state;
/// discoverability is a browser/authenticator storage choice, not an attested claim.
pub(crate) fn require_discoverable_passkey(challenge: &mut CreationChallengeResponse) {
    let selection = challenge
        .public_key
        .authenticator_selection
        .get_or_insert_with(Default::default);
    selection.resident_key = Some(ResidentKeyRequirement::Required);
    selection.require_resident_key = true;
    selection.user_verification = UserVerificationPolicy::Required;
}

fn passkey_assertion_error(error: WebauthnError) -> CoreError {
    match error {
        WebauthnError::CredentialPossibleCompromise => CoreError::WebAuthnCounterRegression,
        WebauthnError::CredentialNotFound | WebauthnError::InvalidUserUniqueId => {
            CoreError::WebAuthnUnknownCredential
        }
        WebauthnError::ChallengeNotFound => CoreError::WebAuthnMissingChallenge,
        WebauthnError::MismatchedChallenge => CoreError::WebAuthnChallengeFailed,
        WebauthnError::Configuration
        | WebauthnError::CredentialRetrievalError
        | WebauthnError::CredentialPersistenceError
        | WebauthnError::CredentialCounterUpdateFailure => CoreError::InternalServerError,
        _ => CoreError::WebAuthnInvalidAssertion,
    }
}

/// Subject of the email a passkey-only account receives instead of a sign-in link.
pub const PASSKEY_REFUSAL_SUBJECT: &str = "Sign-in attempt refused";

/// The refusal email's plain-text body: when, from where and in what, and
/// what to do. Nothing in it lets the reader sign in.
pub fn passkey_refusal_body(
    at: DateTime<Utc>,
    client_address: Option<&str>,
    user_agent: Option<&str>,
) -> String {
    let from = client_address
        .filter(|a| !a.trim().is_empty())
        .unwrap_or("an unknown address");
    format!(
        "Someone asked for an email link to sign in to your account.\n\n\
When: {when}\n\
From: {from}\n\
Browser: {browser}\n\n\
Your account signs in with a passkey only, so no link was sent and nobody was signed in.\n\n\
If this was you, sign in on a device or browser that supports passkeys, such as Safari, Chrome, Edge or Firefox, and choose \"Continue with a passkey\".\n\n\
If it wasn't you, you don't need to do anything: nobody can sign in without your passkey.\n",
        when = at.format("%-d %B %Y, %H:%M UTC"),
        browser = describe_browser(user_agent),
    )
}

pub const PASSKEY_RECOMMENDATION_SUBJECT: &str = "New sign-in to your account";

/// The plain-text email sent when an account that holds a passkey, but does
/// not require it, signs in with an email link from a browser it has not
/// used for that before.
pub fn passkey_recommendation_body(
    at: DateTime<Utc>,
    client_address: Option<&str>,
    user_agent: Option<&str>,
) -> String {
    let from = client_address
        .filter(|a| !a.trim().is_empty())
        .unwrap_or("an unknown address");
    format!(
        "Your account was just signed in to with an email link, from a browser it hasn't used before.\n\n\
When: {when}\n\
From: {from}\n\
Browser: {browser}\n\n\
Your account has a passkey, but it still accepts email links. Anyone who can read your email can sign in with one. We recommend requiring your passkey for every sign-in; then email links stop working for your account.\n\n\
If this wasn't you, someone has access to your email. Secure your email account first.\n",
        when = at.format("%-d %B %Y, %H:%M UTC"),
        browser = describe_browser(user_agent),
    )
}

/// The stored form of a browser's recognition value. The value itself is
/// never stored, so the table cannot be used to pose as a known browser.
pub fn browser_recognition_hash(browser_id: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(browser_id.as_bytes()).to_vec()
}

/// A person-readable "browser on system" from a User-Agent header. Order
/// matters: Chromium-based browsers also say "Chrome" and "Safari", and
/// Chrome says "Safari".
pub fn describe_browser(user_agent: Option<&str>) -> String {
    let Some(ua) = user_agent.filter(|ua| !ua.trim().is_empty()) else {
        return "unknown".to_string();
    };
    let browser = [
        ("Ladybird", "Ladybird"),
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .iter()
    .find(|(marker, _)| ua.contains(marker))
    .map(|(_, name)| *name);
    let system = [
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Macintosh", "macOS"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(marker, _)| ua.contains(marker))
    .map(|(_, name)| *name);
    match (browser, system) {
        (Some(b), Some(s)) => format!("{b} on {s}"),
        (Some(b), None) => b.to_string(),
        (None, Some(s)) => format!("a browser on {s}"),
        (None, None) => "unknown".to_string(),
    }
}

/// Refused sign-ins one client address can add to the audit log per minute.
pub const SIGN_IN_FAILURE_RECORDS_PER_MINUTE: u32 = 30;

#[derive(Clone, Debug)]
pub struct TridentServiceImpl<
    CR,
    RC,
    AS,
    H,
    URA,
    ML,
    UR,
    RR,
    ES,
    SC,
    PRT,
    SE,
    WH,
    ETR,
    TR,
    PPR,
    OER,
    URR,
    TRV,
    SSO,
    EL,
    ADM,
> where
    CR: CredentialRepository,
    RC: RecoveryCodeRepository,
    AS: AuthSessionRepository,
    H: HasherRepository,
    URA: UserRequiredActionRepository,
    ML: MagicLinkRepository,
    UR: UserRepository,
    RR: RealmRepository,
    ES: EmailPort,
    SC: SmtpConfigRepository,
    PRT: PasswordResetTokenRepository,
    SE: SecurityEventRepository,
    WH: WebhookRepository,
    ETR: EmailTemplateRepository,
    TR: TemplateRenderer,
    PPR: PasswordPolicyRepository,
    OER: OtpEnrollmentRepository,
    URR: UserRoleRepository,
    TRV: TokenRevocationPort,
    SSO: SsoSessionPort,
    EL: ElevationRepository,
    ADM: LoginAdmissionPort,
{
    pub(crate) credential_repository: Arc<CR>,
    pub(crate) recovery_code_repository: Arc<RC>,
    pub(crate) auth_session_repository: Arc<AS>,
    pub(crate) hasher_repository: Arc<H>,
    pub(crate) user_required_action_repository: Arc<URA>,
    pub(crate) magic_link_repository: Arc<ML>,
    pub(crate) user_repository: Arc<UR>,
    pub(crate) realm_repository: Arc<RR>,
    pub(crate) email_port: Arc<ES>,
    pub(crate) email_limits: Arc<EmailSendLimits>,
    pub(crate) email_domains: EmailDomainPolicy,
    /// Bounds the audit rows one client address can make by failing.
    pub(crate) failure_records: Arc<crate::domain::common::rate_limit::IpRateLimiter>,
    pub(crate) smtp_config_repository: Arc<SC>,
    pub(crate) password_reset_token_repository: Arc<PRT>,
    pub(crate) security_event_repository: Arc<SE>,
    pub(crate) webhook_repository: Arc<WH>,
    pub(crate) email_template_repository: Arc<ETR>,
    pub(crate) template_renderer: Arc<TR>,
    pub(crate) password_policy_repository: Arc<PPR>,
    pub(crate) otp_enrollment_repository: Arc<OER>,
    pub(crate) user_role_repository: Arc<URR>,
    pub(crate) token_revocation: Arc<TRV>,
    pub(crate) sso_session: Arc<SSO>,
    pub(crate) elevation_repository: Arc<EL>,
    pub(crate) admission: Arc<ADM>,
    pub(crate) flow_recorder: FlowRecorder,
}

impl<CR, RC, AS, H, URA, ML, UR, RR, ES, SC, PRT, SE, WH, ETR, TR, PPR, OER, URR, TRV, SSO, EL, ADM>
    TridentServiceImpl<
        CR,
        RC,
        AS,
        H,
        URA,
        ML,
        UR,
        RR,
        ES,
        SC,
        PRT,
        SE,
        WH,
        ETR,
        TR,
        PPR,
        OER,
        URR,
        TRV,
        SSO,
        EL,
        ADM,
    >
where
    CR: CredentialRepository,
    RC: RecoveryCodeRepository,
    AS: AuthSessionRepository,
    H: HasherRepository,
    URA: UserRequiredActionRepository,
    ML: MagicLinkRepository,
    UR: UserRepository,
    RR: RealmRepository,
    ES: EmailPort,
    SC: SmtpConfigRepository,
    PRT: PasswordResetTokenRepository,
    SE: SecurityEventRepository,
    WH: WebhookRepository,
    ETR: EmailTemplateRepository,
    TR: TemplateRenderer,
    PPR: PasswordPolicyRepository,
    OER: OtpEnrollmentRepository,
    URR: UserRoleRepository,
    TRV: TokenRevocationPort,
    SSO: SsoSessionPort,
    EL: ElevationRepository,
    ADM: LoginAdmissionPort,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        credential_repository: Arc<CR>,
        recovery_code_repository: Arc<RC>,
        auth_session_repository: Arc<AS>,
        hasher_repository: Arc<H>,
        user_required_action_repository: Arc<URA>,
        magic_link_repository: Arc<ML>,
        user_repository: Arc<UR>,
        realm_repository: Arc<RR>,
        email_port: Arc<ES>,
        smtp_config_repository: Arc<SC>,
        password_reset_token_repository: Arc<PRT>,
        security_event_repository: Arc<SE>,
        webhook_repository: Arc<WH>,
        email_template_repository: Arc<ETR>,
        template_renderer: Arc<TR>,
        password_policy_repository: Arc<PPR>,
        otp_enrollment_repository: Arc<OER>,
        user_role_repository: Arc<URR>,
        token_revocation: Arc<TRV>,
        sso_session: Arc<SSO>,
        elevation_repository: Arc<EL>,
        admission: Arc<ADM>,
        flow_recorder: FlowRecorder,
    ) -> Self {
        Self {
            credential_repository,
            recovery_code_repository,
            auth_session_repository,
            hasher_repository,
            user_required_action_repository,
            magic_link_repository,
            user_repository,
            realm_repository,
            email_port,
            email_limits: Arc::new(EmailSendLimits::default()),
            email_domains: EmailDomainPolicy::default(),
            failure_records: Arc::new(
                crate::domain::common::rate_limit::IpRateLimiter::per_minute(
                    SIGN_IN_FAILURE_RECORDS_PER_MINUTE,
                ),
            ),
            smtp_config_repository,
            password_reset_token_repository,
            security_event_repository,
            webhook_repository,
            email_template_repository,
            template_renderer,
            password_policy_repository,
            otp_enrollment_repository,
            user_role_repository,
            token_revocation,
            sso_session,
            elevation_repository,
            admission,
            flow_recorder,
        }
    }

    pub fn with_email_limits(mut self, limits: Arc<EmailSendLimits>) -> Self {
        self.email_limits = limits;
        self
    }

    pub fn with_email_domains(mut self, domains: EmailDomainPolicy) -> Self {
        self.email_domains = domains;
        self
    }

    /// Validates request and realm policy without looking up the recipient.
    pub(crate) async fn prepare_magic_link(
        &self,
        input: &MagicLinkInput,
    ) -> Result<Option<PreparedMagicLink>, CoreError> {
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;
        let realm = scope.realm();

        let settings = self
            .realm_repository
            .get_realm_settings(realm.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .ok_or(CoreError::MagicLinkNotEnabled)?;

        if !settings.magic_link_enabled {
            return Err(CoreError::MagicLinkNotEnabled);
        }

        if settings.passwordless_enabled {
            let code = input
                .session_code
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(CoreError::InvalidSession)?;
            let session = self
                .auth_session_repository
                .get_by_session_code(code)
                .await?
                .in_realm(&scope)?
                .into_inner();
            if session.expires_at <= Utc::now() || session.authenticated {
                return Err(CoreError::InvalidSession);
            }
        }
        let normalized_email =
            crate::domain::authentication::services::normalize_login_email(&input.email);
        // Refused by domain alone, before any lookup or reservation, so the
        // answer is the same whether or not the address has an account.
        if let Some(domain) = self.email_domains.refused_domain(&normalized_email) {
            let _ = self
                .security_event_repository
                .store_event(
                    SecurityEvent::without_actor(
                        realm.id,
                        SecurityEventType::EmailNotSent,
                        EventStatus::Failure,
                    )
                    .with_details(serde_json::json!({
                        "reason": "disposable_email_domain",
                        "domain": domain,
                        "email_type": "magic_link",
                    })),
                )
                .await
                .inspect_err(|e| warn!("Failed to record a refused email domain: {e}"));
            return Err(CoreError::DisposableEmailDomain);
        }
        // Reserve for both known and unknown recipients before issuing any proof,
        // so throttling cannot disclose account existence.
        if let Err(limit) = self
            .email_limits
            .reserve(realm.id.into(), &normalized_email)
        {
            let _ = self.security_event_repository.store_event(
                SecurityEvent::without_actor(realm.id, SecurityEventType::EmailNotSent, EventStatus::Failure)
                    .with_details(serde_json::json!({"reason": "email_rate_limited", "dimension": limit.dimension, "recipient_hash": recipient_hash_hex(&normalized_email), "email_type": "magic_link"}))
            ).await.inspect_err(|e| warn!("Failed to record email limit event: {e}"));
            return Ok(None);
        }
        Ok(Some(PreparedMagicLink {
            scope,
            settings,
            normalized_email,
        }))
    }

    pub(crate) async fn deliver_magic_link(
        &self,
        input: MagicLinkInput,
        prepared: PreparedMagicLink,
    ) -> Result<(), CoreError> {
        let PreparedMagicLink {
            scope,
            settings,
            normalized_email,
        } = prepared;
        let realm = scope.realm();
        let registration = input
            .provider_link
            .as_ref()
            .filter(|intent| intent.registration_username.is_some());
        let user = if registration.is_some() {
            // A new provider registration has no account to look up or reserve.
            // Redemption creates it atomically, and refuses if an account appeared
            // meanwhile. Restarting then asks for explicit existing-account linking.
            None
        } else {
            match self
                .user_repository
                .get_by_email(&normalized_email, realm.id)
                .await
            {
                Ok(Some(user)) => Some(user),
                Ok(None)
                    if input.provider_link.is_none()
                        && settings.passwordless_enabled
                        && settings.user_registration_enabled =>
                {
                    // A null user and no provider intent records email registration.
                    // Only redemption may create the account, after proof of control.
                    None
                }
                Ok(None) => return Ok(()),
                Err(e) => {
                    error!("Failed to look up user during magic link generation: {}", e);
                    return Ok(());
                }
            }
        };
        if user
            .as_ref()
            .is_some_and(|user| !user.enabled || user.is_locked(Utc::now()))
        {
            return Ok(());
        }
        // A passkey-only account gets no link: the email says a sign-in was
        // attempted and refused. The HTTP answer is the same as for any
        // address, and the work matches a link's (cleanup, token hash, one
        // email) so its timing does not single the account out either.
        if input.provider_link.is_none()
            && let Some(user) = &user
        {
            let passkey_only = match self
                .admission
                .account_passkey_rule(realm.id, user.id, None)
                .await
            {
                Ok(rule) => rule == PasskeyRule::Required,
                Err(e) => {
                    error!(error = ?e, "Failed to read the account's passkey rule; sending nothing");
                    return Ok(());
                }
            };
            if passkey_only {
                self.magic_link_repository
                    .cleanup_expired(realm.id.into())
                    .await?;
                let _ = self
                    .hasher_repository
                    .hash_magic_token(&generate_random_token())
                    .await
                    .map_err(|_| CoreError::InternalServerError)?;
                let to = user
                    .email
                    .clone()
                    .unwrap_or_else(|| normalized_email.clone());
                let body = passkey_refusal_body(
                    Utc::now(),
                    input.client_address.as_deref(),
                    input.user_agent.as_deref(),
                );
                let status = match self.smtp_config_repository.get_by_realm_id(realm.id).await {
                    Ok(Some(smtp_config)) => match self
                        .email_port
                        .send_email(&smtp_config, &to, PASSKEY_REFUSAL_SUBJECT, &body, None)
                        .await
                    {
                        Ok(()) => (SecurityEventType::EmailSent, EventStatus::Success),
                        Err(e) => {
                            error!(error = ?e, "Failed to send a passkey-only refusal email");
                            (SecurityEventType::EmailNotSent, EventStatus::Failure)
                        }
                    },
                    _ => (SecurityEventType::EmailNotSent, EventStatus::Failure),
                };
                let _ = self
                    .security_event_repository
                    .store_event(
                        SecurityEvent::new(realm.id, status.0, status.1, user.id).with_details(
                            serde_json::json!({
                                "email_type": "passkey_required_refusal",
                                "user_id": user.id.to_string(),
                            }),
                        ),
                    )
                    .await
                    .inspect_err(|e| warn!("Failed to record passkey refusal email event: {e}"));
                return Ok(());
            }
        }
        let user_id = user.as_ref().map(|user| user.id);
        let delivery_email = user
            .as_ref()
            .and_then(|user| user.email.clone())
            .unwrap_or_else(|| normalized_email.clone());
        if let Some(intent) = &input.provider_link {
            let code = input
                .session_code
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(CoreError::InvalidSession)?;
            let session = self
                .auth_session_repository
                .get_by_session_code(code)
                .await?
                .in_realm(&scope)?
                .into_inner();
            if session.expires_at <= Utc::now()
                || session.authenticated
                || session.code.is_some()
                || session.user_id.is_some()
                || intent.email != delivery_email
                || (registration.is_none() && user_id != Some(intent.user_id))
                || registration.is_some_and(|intent| {
                    intent.user_id.is_nil()
                        || intent
                            .registration_username
                            .as_ref()
                            .is_none_or(|name| name.trim().is_empty())
                })
            {
                return Err(CoreError::InvalidSession);
            }
        }
        let email_event = |kind, status| match user_id {
            Some(user_id) => SecurityEvent::new(realm.id, kind, status, user_id),
            None => SecurityEvent::without_actor(realm.id, kind, status),
        };
        self.magic_link_repository
            .cleanup_expired(realm.id.into())
            .await?;
        let magic_token_id = generate_uuid_v7();
        let magic_token = generate_random_token();
        let magic_token_hash = self
            .hasher_repository
            .hash_magic_token(&magic_token)
            .await
            .map_err(|_| CoreError::InternalServerError)?;
        let ttl_minutes = settings.magic_link_ttl;
        let expires_at = Utc::now() + Duration::minutes(ttl_minutes as i64);
        let auth_session_code = input
            .session_code
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());

        // Recorded before the link exists: a failed write could otherwise leave
        // an earlier `true` in place, and the link would open a persistent
        // session the user just declined. A vanished auth session holds no
        // stale choice, and the link cannot complete it anyway.
        if let Some(session_code) = auth_session_code {
            match self
                .auth_session_repository
                .set_remember_me(session_code, input.remember_me)
                .await
            {
                Ok(()) | Err(AuthenticationError::NotFound) => {}
                Err(e) => {
                    error!(error = ?e, "Failed to record the remember-me choice for a magic link");
                    return Err(CoreError::InternalServerError);
                }
            }
        }

        self.magic_link_repository
            .create_magic_link(
                user_id,
                realm.id.into(),
                magic_token_id,
                &magic_token_hash,
                expires_at,
                auth_session_code,
                delivery_email.clone(),
                input.provider_link.clone(),
            )
            .await?;

        let template_id = realm
            .settings
            .as_ref()
            .and_then(|s| s.magic_link_template_id);

        match (
            template_id,
            self.smtp_config_repository.get_by_realm_id(realm.id).await,
        ) {
            (Some(tid), Ok(Some(smtp_config))) => {
                let magic_link_url = format!(
                    "{}/realms/{}/authentication/magic-link?token_id={}&magic_token={}",
                    input.base_url, realm.name, magic_token_id, magic_token
                );
                let body = format!(
                    "Click the link below to sign in or create your account:\n{magic_link_url}\n\nThis link expires in {ttl_minutes} minutes.\n\nIf you did not request this, please ignore this email.",
                );

                let body = if let Some(intent) = &input.provider_link {
                    format!(
                        "Confirm your email to connect {} to your account:\n{magic_link_url}\n\nThis will allow that provider identity to sign in to your account. This link expires in {ttl_minutes} minutes. If you did not request this connection, do not open the link.",
                        intent.provider_name
                    )
                } else {
                    body
                };
                // Run the same template rendering and delivery for existing and
                // prospective accounts. Do not personalize pre-authentication mail
                // with stored profile data or reveal whether an account exists.
                let rendered = if input.provider_link.is_none() {
                    self.render_email_template(
                        &scope,
                        tid,
                        None,
                        input.user_agent.as_deref(),
                        &[
                            ("user.email", delivery_email.as_str()),
                            ("magic_link", magic_link_url.as_str()),
                            ("expiration", &format!("{ttl_minutes} minutes")),
                        ],
                        "Your magic link",
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                let (subject, html_body) = rendered
                    .map(|(subject, html)| (subject, Some(html)))
                    .unwrap_or_else(|| {
                        (
                            if input.provider_link.is_some() {
                                "Confirm connecting your sign-in provider".to_string()
                            } else {
                                "Your magic link".to_string()
                            },
                            None,
                        )
                    });

                match self
                    .email_port
                    .send_email(&smtp_config, &delivery_email, &subject, &body, html_body)
                    .await
                {
                    Ok(()) => {
                        let _ = self
                            .security_event_repository
                            .store_event(
                                email_event(SecurityEventType::EmailSent, EventStatus::Success)
                                    .with_details(serde_json::json!({
                                        "template_id": tid.to_string(),
                                        "email_type": "magic_link",
                                        "user_id": user_id.map(|id| id.to_string()),
                                    })),
                            )
                            .await
                            .inspect_err(|e| warn!("Failed to log email sent event: {}", e));
                    }
                    Err(e) => {
                        warn!("Failed to send magic link email: {}", e);
                        let _ = self
                            .security_event_repository
                            .store_event(
                                email_event(SecurityEventType::EmailNotSent, EventStatus::Failure)
                                    .with_details(serde_json::json!({
                                        "reason": format!("Failed to send magic link email: {}", e),
                                        "email_type": "magic_link",
                                        "error_code": "SMTP_SEND_FAILED",
                                        "template_id": tid.to_string(),
                                        "user_id": user_id.map(|id| id.to_string()),
                                    })),
                            )
                            .await
                            .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
                    }
                }
            }
            (None, _) => {
                warn!(
                    "No magic link email template configured for realm {}",
                    realm.name
                );
                let _ = self
                    .security_event_repository
                    .store_event(
                        email_event(SecurityEventType::EmailNotSent, EventStatus::Failure)
                        .with_details(serde_json::json!({
                            "reason": format!("No magic_link email template configured for realm {}", realm.name),
                            "email_type": "magic_link",
                            "error_code": "TEMPLATE_NOT_CONFIGURED",
                            "user_id": user_id.map(|id| id.to_string()),
                        })),
                    )
                    .await
                    .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
            }
            (_, _) => {
                warn!("SMTP not configured for realm, logging magic link instead");

                let _ = self
                    .security_event_repository
                    .store_event(
                        email_event(SecurityEventType::EmailNotSent, EventStatus::Failure)
                            .with_details(serde_json::json!({
                                "reason": format!("SMTP not configured for realm {}", realm.name),
                                "email_type": "magic_link",
                                "error_code": "SMTP_NOT_CONFIGURED",
                                "user_id": user_id.map(|id| id.to_string()),
                            })),
                    )
                    .await
                    .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
            }
        }

        Ok(())
    }

    /// Records a refused passkey or email-link sign-in in the audit log.
    /// Past the per-address budget the failure is only logged, so a flood of
    /// failures cannot turn into a flood of audit writes.
    pub(crate) async fn record_sign_in_failure(
        &self,
        realm_name: &str,
        method: &'static str,
        error: &CoreError,
    ) {
        if matches!(error, CoreError::InternalServerError) {
            return;
        }
        let ip = crate::domain::common::request_origin::current()
            .and_then(|origin| origin.ip_address)
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
        if let Some(ip) = ip
            && !self.failure_records.allow(ip)
        {
            warn!(%ip, method, reason = error.reason(), "Sign-in failure not recorded: this address is over its audit budget");
            return;
        }
        let Ok(scope) = RealmScope::resolve(self.realm_repository.as_ref(), realm_name).await
        else {
            return;
        };
        let _ = self
            .security_event_repository
            .store_event(
                SecurityEvent::without_actor(
                    scope.id(),
                    SecurityEventType::LoginFailure,
                    EventStatus::Failure,
                )
                .with_details(serde_json::json!({
                    "reason": error.reason(),
                    "method": method,
                })),
            )
            .await
            .inspect_err(|e| warn!("Failed to record a sign-in failure: {e}"));
    }

    /// Check client-address attempts before any recipient lookup. Unknown addresses share a bucket.
    pub async fn check_email_ip(
        &self,
        realm_name: &str,
        ip: Option<std::net::IpAddr>,
    ) -> Result<(), CoreError> {
        if let Err(limit) = self.email_limits.check_ip(ip) {
            if let Ok(scope) = RealmScope::resolve(self.realm_repository.as_ref(), realm_name).await
            {
                let _ = self.security_event_repository.store_event(
                    SecurityEvent::without_actor(scope.id(), SecurityEventType::EmailNotSent, EventStatus::Failure)
                        .with_details(serde_json::json!({"reason": "email_rate_limited", "dimension": limit.dimension}))
                ).await.inspect_err(|e| warn!("Failed to record email limit event: {e}"));
            }
            return Err(CoreError::EmailRateLimited {
                retry_after_seconds: limit.retry_after_seconds,
            });
        }
        Ok(())
    }

    /// `login` is the login the step belongs to: a level its client asked
    /// for and its factors do not reach yet holds the user to MFA.
    async fn pending_auth_step_for(
        &self,
        user_id: Uuid,
        scope: &RealmScope,
        actions_satisfied_by_path: &[RequiredAction],
        login: Option<&AuthSession>,
    ) -> Result<Option<PendingAuthStep>, CoreError> {
        let user = self
            .user_repository
            .get_by_id(user_id)
            .await?
            .in_realm(scope)?
            .into_inner();

        let credentials = self
            .credential_repository
            .get_credentials_by_user_id(user_id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?;

        let has_otp_credential = credentials
            .iter()
            .any(|credential| credential.credential_type == CredentialType::Otp);
        let has_temporary_password = credentials.iter().any(|credential| credential.temporary);

        let roles = self.user_role_repository.get_user_roles(user_id).await?;

        let settings = self
            .realm_repository
            .get_realm_settings(user.realm_id)
            .await?;

        let needs_verified_email = settings.as_ref().is_some_and(|s| s.passwordless_enabled)
            && (!user.email_verified
                || user
                    .email
                    .as_deref()
                    .is_none_or(|email| email.trim().is_empty()));
        let mut persisted_actions = user
            .required_actions
            .into_iter()
            .filter(|action| !actions_satisfied_by_path.contains(action))
            .collect::<Vec<RequiredAction>>();

        if needs_verified_email {
            // Verify contact before enrolling credentials or other account setup.
            persisted_actions = vec![RequiredAction::VerifyEmail];
        }

        let default_acr_loa_map = AcrLoaMap::default();
        let acr_loa_map = settings
            .as_ref()
            .map_or(&default_acr_loa_map, |settings| &settings.acr_loa_map);

        Ok(pending_auth_step(
            &persisted_actions,
            settings.as_ref(),
            &roles,
            has_otp_credential,
            has_temporary_password,
            login.and_then(|login| login.level_still_owed(user_id, acr_loa_map)),
        ))
    }

    /// Remember the browser that redeemed an email link and, when it is new
    /// to an account whose passkey rule is waived, recommend requiring the
    /// passkey. Nothing here can fail the sign-in it follows.
    async fn note_email_link_browser(
        &self,
        scope: &RealmScope,
        user_id: Uuid,
        input: &VerifyMagicLinkInput,
    ) {
        let realm_id = scope.realm().id;
        let known = match self
            .magic_link_repository
            .remember_browser(
                realm_id.into(),
                user_id,
                browser_recognition_hash(&input.browser_id),
                describe_browser(input.user_agent.as_deref()),
            )
            .await
        {
            Ok(known) => known,
            Err(e) => {
                warn!(error = ?e, "Failed to record the browser that redeemed an email link");
                return;
            }
        };
        if known {
            return;
        }
        match self
            .admission
            .account_passkey_rule(realm_id, user_id, None)
            .await
        {
            Ok(PasskeyRule::Waived) => {}
            Ok(_) => return,
            Err(e) => {
                warn!(error = ?e, "Failed to read the account's passkey rule");
                return;
            }
        }
        let Some(to) = self
            .user_repository
            .get_by_id(user_id)
            .await
            .ok()
            .and_then(|user| user.in_realm(scope).ok())
            .and_then(|user| user.into_inner().email)
        else {
            return;
        };
        let body = passkey_recommendation_body(
            Utc::now(),
            input.client_address.as_deref(),
            input.user_agent.as_deref(),
        );
        let status = match self.smtp_config_repository.get_by_realm_id(realm_id).await {
            Ok(Some(smtp_config)) => match self
                .email_port
                .send_email(
                    &smtp_config,
                    &to,
                    PASSKEY_RECOMMENDATION_SUBJECT,
                    &body,
                    None,
                )
                .await
            {
                Ok(()) => (SecurityEventType::EmailSent, EventStatus::Success),
                Err(e) => {
                    error!(error = ?e, "Failed to send a passkey recommendation email");
                    (SecurityEventType::EmailNotSent, EventStatus::Failure)
                }
            },
            _ => (SecurityEventType::EmailNotSent, EventStatus::Failure),
        };
        let _ = self
            .security_event_repository
            .store_event(
                SecurityEvent::new(realm_id, status.0, status.1, user_id).with_details(
                    serde_json::json!({
                        "email_type": "passkey_recommendation",
                        "user_id": user_id.to_string(),
                    }),
                ),
            )
            .await
            .inspect_err(|e| warn!("Failed to record passkey recommendation email event: {e}"));
    }

    async fn passkey_offer_for(
        &self,
        user_id: Uuid,
        scope: &RealmScope,
    ) -> Result<bool, CoreError> {
        let settings = self.realm_repository.get_realm_settings(scope.id()).await?;
        if !settings
            .as_ref()
            .is_some_and(|s| s.passwordless_enabled && s.passkey_enabled)
        {
            return Ok(false);
        }
        let user = self
            .user_repository
            .get_by_id(user_id)
            .await?
            .in_realm(scope)?
            .into_inner();
        let credentials = self
            .credential_repository
            .get_credentials_by_user_id(user_id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?;
        Ok(crate::domain::trident::mfa_policy::should_offer_passkey(
            settings.as_ref(),
            user.email_verified
                && user
                    .email
                    .as_deref()
                    .is_some_and(|email| !email.trim().is_empty()),
            credentials
                .iter()
                .any(|c| c.credential_type == CredentialType::WebAuthnPublicKeyCredential),
        ))
    }

    async fn step_requires(
        &self,
        user_id: Uuid,
        scope: &RealmScope,
        action: RequiredAction,
        login: Option<&AuthSession>,
    ) -> Result<bool, CoreError> {
        let pending = self
            .pending_auth_step_for(user_id, scope, &[], login)
            .await?;
        match pending {
            Some(PendingAuthStep::RequiredActions(actions)) => Ok(actions.contains(&action)),
            _ if action == RequiredAction::ConfigurePasskey => {
                self.passkey_offer_for(user_id, scope).await
            }
            _ => Ok(false),
        }
    }

    async fn store_auth_code_and_generate_login_url(
        &self,
        auth_session: &AuthSession,
        user_id: Uuid,
        scope: &RealmScope,
        actions_satisfied_by_path: &[RequiredAction],
        webapp_base_url: &str,
    ) -> Result<LoginFinish, CoreError> {
        if let Some(step) = self
            .pending_auth_step_for(
                user_id,
                scope,
                actions_satisfied_by_path,
                Some(auth_session),
            )
            .await?
        {
            warn!(
                user_id = %user_id,
                ?step,
                "refusing to issue an authorization code while an authentication step is due"
            );

            return Err(CoreError::Forbidden(
                "an authentication step is still due for this user".to_string(),
            ));
        }

        self.complete_login(auth_session, user_id, scope, webapp_base_url)
            .await
    }

    /// Move a login forward once one of its steps succeeded. `satisfied` is what
    /// that step just completed, so a failed clean-up of its row cannot send the
    /// user back to it.
    async fn progress_login(
        &self,
        step: LoginStep<'_>,
        user_id: Uuid,
        scope: &RealmScope,
        satisfied: &[RequiredAction],
    ) -> Result<LoginProgress, CoreError> {
        let session_code =
            Uuid::parse_str(step.session_code).map_err(|_| CoreError::SessionCreateError)?;
        let auth_session = self.login_of(session_code, scope).await?;

        match self
            .pending_auth_step_for(user_id, scope, satisfied, Some(&auth_session))
            .await?
        {
            Some(PendingAuthStep::RequiredActions(actions)) => {
                return Ok(LoginProgress::ActionsPending(actions));
            }
            Some(PendingAuthStep::OtpChallenge) if !step.second_factor_verified => {
                warn!(user_id = %user_id, "Refused to complete a login: the OTP was not answered");
                return Err(CoreError::Forbidden(
                    "the second factor of this login is still due".to_string(),
                ));
            }
            _ => {}
        }

        if !satisfied.contains(&RequiredAction::ConfigurePasskey)
            && self.passkey_offer_for(user_id, scope).await?
        {
            return Ok(LoginProgress::ActionsPending(vec![
                RequiredAction::ConfigurePasskey,
            ]));
        }

        let (login_url, sso_session) = self
            .complete_login(&auth_session, user_id, scope, step.webapp_base_url)
            .await?
            .into_parts();

        Ok(LoginProgress::Completed {
            login_url,
            sso_session,
        })
    }

    async fn login_of(
        &self,
        session_code: Uuid,
        scope: &RealmScope,
    ) -> Result<AuthSession, CoreError> {
        Ok(self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::SessionNotFound)?
            .in_realm(scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner())
    }

    /// Record on the login a factor `user_id` just answered.
    async fn record_factor(
        &self,
        auth_session: &mut AuthSession,
        user_id: Uuid,
        factor: AuthenticationFactor,
    ) -> Result<(), CoreError> {
        let verified = VerifiedFactor::now(user_id, factor);

        self.auth_session_repository
            .record_verified_factor(auth_session.id, verified)
            .await
            .map_err(|e| {
                warn!(error = ?e, ?factor, "Failed to record a factor on the login");
                CoreError::InternalServerError
            })?;
        auth_session.verified_factors.push(verified);

        Ok(())
    }

    /// Record the "remember me" choice made alongside a first factor that
    /// completes the login on its own (passkey).
    async fn record_remember_me(
        &self,
        auth_session: &mut AuthSession,
        remember_me: bool,
    ) -> Result<(), CoreError> {
        if auth_session.remember_me == remember_me {
            return Ok(());
        }

        self.auth_session_repository
            .set_remember_me(auth_session.id, remember_me)
            .await
            .map_err(|e| {
                warn!(error = ?e, "Failed to record the remember-me choice");
                CoreError::InternalServerError
            })?;
        auth_session.remember_me = remember_me;

        Ok(())
    }

    /// End a login: open the SSO session it completes into, stamp the
    /// authorization code, and bind the two so the code exchange joins that
    /// session instead of opening another one.
    async fn complete_login(
        &self,
        auth_session: &AuthSession,
        user_id: Uuid,
        scope: &RealmScope,
        webapp_base_url: &str,
    ) -> Result<LoginFinish, CoreError> {
        let user = self
            .user_repository
            .get_by_id(user_id)
            .await?
            .in_realm(scope)?
            .into_inner();

        if !user.enabled {
            warn!(user_id = %user_id, "Refused to complete a login: the account is disabled");
            return Err(CoreError::UserDisabled);
        }

        if user.is_locked(Utc::now()) {
            warn!(user_id = %user_id, "Refused to complete a login: the account is locked");
            return Err(CoreError::AccountLocked);
        }

        let admission = self
            .admission
            .admit(AdmitLoginInput {
                primary_authentication: false,
                user_id,
                auth_session: auth_session.clone(),
                scope: scope.clone(),
                webapp_base_url: webapp_base_url.to_string(),
            })
            .await?;

        match admission {
            LoginAdmission::ConsentRequired { redirect_url } => {
                return Ok(LoginFinish::ConsentRequired { redirect_url });
            }
            LoginAdmission::ActionsRequired { .. } => {
                return Err(CoreError::Forbidden(
                    "An authentication step is still due".into(),
                ));
            }
            LoginAdmission::Proceed => {}
        }

        let sso_session = self
            .sso_session
            .open_for_login(
                scope,
                user_id,
                auth_session.client_id,
                auth_session.remember_me,
                auth_session.reauth_session_id,
                auth_session.factors_of(user_id),
                auth_session.auth_evidence.clone(),
            )
            .await?;

        let authorization_code = generate_random_string();

        self.auth_session_repository
            .complete_login(
                auth_session.id,
                authorization_code.clone(),
                user_id,
                sso_session.session_id,
                None,
            )
            .await
            .map_err(|e| {
                warn!(
                    auth_session_id = %auth_session.id,
                    sso_session_id = %sso_session.session_id,
                    error = ?e,
                    "failed to complete the login on the auth session"
                );
                CoreError::AuthorizationCodeStorageFailed
            })?;

        Ok(LoginFinish::Completed {
            login_url: login_url_from(format_auth_completion(auth_session, &authorization_code)?)?,
            sso_session,
        })
    }

    async fn render_email_template(
        &self,
        scope: &RealmScope,
        template_id: Uuid,
        user: Option<&crate::domain::user::entities::User>,
        user_agent: Option<&str>,
        extra_vars: &[(&str, &str)],
        fallback_subject: &str,
    ) -> Result<(String, String), CoreError> {
        let template = self
            .email_template_repository
            .get_by_id(scope.id().into(), template_id)
            .await?
            .in_realm(scope)?
            .ok_or(CoreError::EmailTemplateNotFound)?;

        let structure = self
            .template_renderer
            .sanitize_structure(&template.get().structure)?;
        let mjml = self.template_renderer.render_to_intermediate(&structure)?;
        let html = self.template_renderer.render_to_html(&mjml)?;

        let mut variables = std::collections::HashMap::new();
        variables.insert(
            "user.first_name".to_string(),
            user.and_then(|u| u.firstname.clone()).unwrap_or_default(),
        );
        variables.insert(
            "user.last_name".to_string(),
            user.and_then(|u| u.lastname.clone()).unwrap_or_default(),
        );
        variables.insert(
            "user.email".to_string(),
            user.and_then(|u| u.email.clone()).unwrap_or_default(),
        );
        insert_request_variables(&mut variables, Utc::now(), user_agent);
        for (key, value) in extra_vars {
            variables.insert(key.to_string(), value.to_string());
        }

        Ok((
            template_subject(&structure, &variables, fallback_subject),
            interpolate_variables(&html, &variables),
        ))
    }

    /// Finishes a discoverable ceremony: the assertion names its account by
    /// user handle, and only that account's own passkey may have signed it.
    async fn finish_discoverable_passkey(
        &self,
        webauthn: &Webauthn,
        credential: &PublicKeyCredential,
        authentication: DiscoverableAuthentication,
        scope: &RealmScope,
    ) -> Result<(AuthenticationResult, Scoped<User>), CoreError> {
        let user_handle = credential
            .get_user_unique_id()
            .ok_or(CoreError::WebAuthnUnknownCredential)?;

        let (user, stored) = self
            .resolve_webauthn_credential(credential.raw_id.as_ref(), user_handle, scope)
            .await?;

        let passkey = match stored.credential_data {
            CredentialData::WebAuthn { credential } => Passkey::from(*credential),
            _ => return Err(CoreError::InternalServerError),
        };

        let dk: DiscoverableKey = passkey.into();
        let auth_result = webauthn
            .finish_discoverable_authentication(credential, authentication, &[dk])
            .map_err(|e| {
                error!("Error during discoverable authentication: {e:?}");
                passkey_assertion_error(e)
            })?;

        Ok((auth_result, user))
    }

    async fn resolve_webauthn_credential(
        &self,
        credential_id: &[u8],
        user_handle: &[u8],
        scope: &RealmScope,
    ) -> Result<(Scoped<User>, Credential), CoreError> {
        let user_uuid =
            Uuid::from_slice(user_handle).map_err(|_| CoreError::WebAuthnUnknownCredential)?;

        let user = self
            .user_repository
            .get_by_id(user_uuid)
            .await
            .map_err(|error| match error {
                CoreError::NotFound => CoreError::WebAuthnUnknownCredential,
                error => error,
            })?
            .in_realm(scope)
            .map_err(|_| CoreError::WebAuthnUnknownCredential)?;

        let credential = self
            .credential_repository
            .get_webauthn_credential_by_credential_id_and_user(credential_id, &user)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .ok_or(CoreError::WebAuthnUnknownCredential)?;

        Ok((user, credential))
    }
}

impl<CR, RC, AS, H, URA, ML, UR, RR, ES, SC, PRT, SE, WH, ETR, TR, PPR, OER, URR, TRV, SSO, EL, ADM>
    TridentService
    for TridentServiceImpl<
        CR,
        RC,
        AS,
        H,
        URA,
        ML,
        UR,
        RR,
        ES,
        SC,
        PRT,
        SE,
        WH,
        ETR,
        TR,
        PPR,
        OER,
        URR,
        TRV,
        SSO,
        EL,
        ADM,
    >
where
    CR: CredentialRepository,
    RC: RecoveryCodeRepository,
    AS: AuthSessionRepository,
    H: HasherRepository,
    URA: UserRequiredActionRepository,
    ML: MagicLinkRepository,
    UR: UserRepository,
    RR: RealmRepository,
    ES: EmailPort,
    SC: SmtpConfigRepository,
    PRT: PasswordResetTokenRepository,
    SE: SecurityEventRepository,
    WH: WebhookRepository,
    ETR: EmailTemplateRepository,
    TR: TemplateRenderer,
    PPR: PasswordPolicyRepository,
    OER: OtpEnrollmentRepository,
    URR: UserRoleRepository,
    TRV: TokenRevocationPort,
    SSO: SsoSessionPort,
    EL: ElevationRepository,
    ADM: LoginAdmissionPort,
{
    async fn continue_login(
        &self,
        identity: Identity,
        realm_name: String,
        session_code: String,
        webapp_base_url: String,
        second_factor_verified: bool,
        skip_action: Option<RequiredAction>,
    ) -> Result<LoginProgress, CoreError> {
        let Identity::User(user) = identity else {
            return Err(CoreError::InvalidCredentials);
        };
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &realm_name).await?;
        let user = self
            .user_repository
            .get_by_id(user.id)
            .await?
            .in_realm(&scope)?
            .into_inner();
        if !user.enabled || user.is_locked(Utc::now()) {
            return Err(CoreError::InvalidCredentials);
        }
        let session = self
            .auth_session_repository
            .get_by_session_code(
                Uuid::parse_str(&session_code).map_err(|_| CoreError::InvalidSession)?,
            )
            .await?
            .in_realm(&scope)?
            .into_inner();
        if session.expires_at <= Utc::now()
            || session.authenticated
            || session.user_id.is_some_and(|id| id != user.id)
        {
            return Err(CoreError::InvalidSession);
        }
        let satisfied = match skip_action {
            None => vec![],
            Some(RequiredAction::ConfigurePasskey) => {
                // A stored action is mandatory even when the realm would also offer enrollment.
                if user
                    .required_actions
                    .contains(&RequiredAction::ConfigurePasskey)
                    || !self.passkey_offer_for(user.id, &scope).await?
                    || matches!(
                        self.pending_auth_step_for(user.id, &scope, &[], Some(&session))
                            .await?,
                        Some(PendingAuthStep::RequiredActions(_))
                    )
                {
                    return Err(CoreError::Forbidden(
                        "only the optional passkey offer can be skipped".into(),
                    ));
                }
                vec![RequiredAction::ConfigurePasskey]
            }
            Some(_) => {
                return Err(CoreError::Forbidden(
                    "this login action cannot be skipped".into(),
                ));
            }
        };
        self.progress_login(
            LoginStep {
                session_code: &session_code,
                webapp_base_url: &webapp_base_url,
                second_factor_verified,
            },
            user.id,
            &scope,
            &satisfied,
        )
        .await
    }

    async fn generate_recovery_code(
        &self,
        identity: Identity,
        input: GenerateRecoveryCodeInput,
    ) -> Result<GenerateRecoveryCodeOutput, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("is not user".to_string()));
        }

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;

        elevation::claim(
            self.elevation_repository.as_ref(),
            &scope,
            Claim {
                caller: user.get().id,
                session_id: input.session_id,
                elevation_id: ElevationId::new(input.elevation_id),
                now: Utc::now(),
            },
        )
        .await?
        .primary()?;

        let format =
            RecoveryCodeFormat::try_from(input.format).map_err(CoreError::RecoveryCodeGenError)?;

        let stored_codes = self
            .credential_repository
            .get_credentials_by_user_id(user.get().id)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .into_iter()
            .filter(|cred| cred.credential_type.as_str() == "recovery-code")
            .collect::<Vec<Credential>>();

        let codes = self
            .recovery_code_repository
            .generate_n_recovery_code(input.amount as usize);

        // These are probably not concurrent jobs !
        // They should be parallelized with threads instead of IO tasks for faster operation
        let futures = codes
            .iter()
            .map(|code| self.recovery_code_repository.secure_for_storage(code));
        let secure_codes = try_join_all(futures).await?;

        self.credential_repository
            .create_recovery_code_credentials(user.get().id, secure_codes)
            .await
            .map_err(|e| {
                error!("{e}");
                CoreError::InternalServerError
            })?;

        // Once new codes stored it's now safe to invalidate the previous recovery codes
        let _ = {
            let futures = stored_codes
                .into_iter()
                .map(|c| self.credential_repository.delete_by_id(&user, c.id));
            try_join_all(futures).await
        }
        .map_err(|e| {
            error!("Failed to delete previously fetched credentials: {e}");
            CoreError::InternalServerError
        })?;

        // Now format the codes into human-readable format for
        // distribution to the user
        let codes = codes
            .into_iter()
            .map(|c| format_code(&c, format.clone()))
            .collect::<Vec<String>>();

        Ok(GenerateRecoveryCodeOutput { codes })
    }

    async fn burn_recovery_code(
        &self,
        identity: Identity,
        input: BurnRecoveryCodeInput,
    ) -> Result<BurnRecoveryCodeOutput, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("Is not an user".to_string()));
        }

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let format =
            RecoveryCodeFormat::try_from(input.format).map_err(CoreError::RecoveryCodeBurnError)?;

        let user_code = decode_string(input.code, format)?;

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let mut auth_session = self.login_of(session_code, &scope).await?;

        let user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;

        let user_credentials = self
            .credential_repository
            .get_credentials_by_user_id(user.get().id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?;

        if !user_credentials
            .iter()
            .any(|credential| credential.credential_type == CredentialType::Otp)
        {
            warn!(
                user_id = %user.get().id,
                "Refused a recovery code: no OTP challenge is due for this login"
            );
            return Err(CoreError::Forbidden(
                "a recovery code only answers a pending OTP challenge".to_string(),
            ));
        }

        let recovery_code_creds = user_credentials
            .into_iter()
            .filter(|cred| cred.credential_type == CredentialType::RecoveryCode)
            .collect::<Vec<Credential>>();

        // This is a suboptimal way to do it but I was having ownership errors
        let mut burnt_code: Option<Credential> = None;
        for code_cred in recovery_code_creds.into_iter() {
            if let CredentialData::Hash {
                hash_iterations,
                algorithm,
            } = &code_cred.credential_data
            {
                let salt = code_cred
                    .salt
                    .as_ref()
                    .ok_or(CoreError::InternalServerError)?;

                let result = self
                    .recovery_code_repository
                    .verify(
                        &user_code,
                        &code_cred.secret_data,
                        *hash_iterations,
                        algorithm,
                        salt,
                    )
                    .await?;

                if result {
                    burnt_code = Some(code_cred);
                    break;
                }
            } else {
                error!(
                    "A recovery code credential has no Hash credential data. This is a server bug. Do not forward this message back to the user"
                );
                return Err(CoreError::InternalServerError);
            }
        }

        // This doesn't check if there are multiple matches because it is not necessarly a bug
        // It is highly unlikely but a user may have multiple identical recovery codes
        // or it could also be a duplicate storage bug.
        // Anyway, this is not the place to check such a bug
        let burnt_code = burnt_code.ok_or_else(|| {
            CoreError::RecoveryCodeBurnError(
                "The provided code is invalid or has already been used".to_string(),
            )
        })?;

        self
            .credential_repository
            .delete_by_id(&user, burnt_code.id)
            .await
            .map_err(|e| {
                error!("Failed to delete a credential even though it was just fetched with the same repository: {e}");
                CoreError::InternalServerError
            })?;

        self.record_factor(
            &mut auth_session,
            user.get().id,
            AuthenticationFactor::RecoveryCode,
        )
        .await?;

        let progress = self
            .progress_login(
                LoginStep {
                    session_code: &input.session_code,
                    webapp_base_url: &input.webapp_base_url,
                    second_factor_verified: true,
                },
                user.get().id,
                &scope,
                &[],
            )
            .await?;

        Ok(BurnRecoveryCodeOutput { progress })
    }

    async fn webauthn_public_key_create_options(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyCreateOptionsInput,
    ) -> Result<WebAuthnPublicKeyCreateOptionsOutput, CoreError> {
        let user = match identity {
            Identity::User(user) => user,
            _ => return Err(CoreError::Forbidden("is not user".to_string())),
        };

        let settings = self
            .realm_repository
            .get_realm_settings(user.realm_id)
            .await?
            .ok_or(CoreError::InvalidRealm)?;
        if settings.passwordless_enabled
            && (!user.email_verified
                || user
                    .email
                    .as_deref()
                    .is_none_or(|email| email.trim().is_empty()))
        {
            return Err(CoreError::Forbidden(
                "Verify contact email before enrolling a passkey".into(),
            ));
        }

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let scope = RealmScope::from_realm(
            self.realm_repository
                .get_by_id(user.realm_id)
                .await?
                .ok_or(CoreError::InvalidRealm)?,
        );

        let auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        let webauthn = build_webauthn_client(input.rp_info)?;

        if !user
            .required_actions
            .contains(&RequiredAction::ConfigurePasskey)
            && !(settings.passwordless_enabled
                && settings.passkey_enabled
                && self
                    .step_requires(user.id, &scope, RequiredAction::ConfigurePasskey, None)
                    .await?)
        {
            return Err(CoreError::Forbidden(
                "passkey enrollment was not requested for this user".into(),
            ));
        }

        let credentials = self
            .credential_repository
            .get_webauthn_public_key_credentials(user.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let credentials = {
            let filtered = credentials
                .into_iter()
                .filter_map(|v| v.webauthn_credential_id)
                .collect::<Vec<CredentialID>>();
            if filtered.is_empty() {
                None
            } else {
                Some(filtered)
            }
        };

        let (mut ccr, pr) = webauthn
            .start_passkey_registration(
                user.id,
                user.email.as_deref().unwrap_or(""),
                &user.username,
                credentials,
            )
            .map_err(|e| {
                error!("Failed to generate webauthn challenge: {e:?}");
                CoreError::InternalServerError
            })?;

        require_discoverable_passkey(&mut ccr);

        let _ = self
            .auth_session_repository
            .save_webauthn_challenge(auth_session.id, WebAuthnChallenge::Registration(pr))
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        Ok(WebAuthnPublicKeyCreateOptionsOutput(ccr))
    }

    async fn webauthn_public_key_create(
        &self,
        identity: Identity,
        input: WebAuthnValidatePublicKeyInput,
    ) -> Result<WebAuthnValidatePublicKeyOutput, CoreError> {
        let user = match identity {
            Identity::User(user) => user,
            _ => return Err(CoreError::Forbidden("is not user".to_string())),
        };

        let settings = self
            .realm_repository
            .get_realm_settings(user.realm_id)
            .await?
            .ok_or(CoreError::InvalidRealm)?;
        if settings.passwordless_enabled
            && (!user.email_verified
                || user
                    .email
                    .as_deref()
                    .is_none_or(|email| email.trim().is_empty()))
        {
            return Err(CoreError::Forbidden(
                "Verify contact email before enrolling a passkey".into(),
            ));
        }

        // Same reasoning as `verify_otp`: this route is reachable with a temporary token
        // obtained from the password alone, so enrolling a passkey must be something the
        // server asked for, not something a caller can decide to do.
        let required_actions = self
            .user_required_action_repository
            .get_required_actions(user.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let scope = RealmScope::from_realm(
            self.realm_repository
                .get_by_id(user.realm_id)
                .await?
                .ok_or(CoreError::InvalidRealm)?,
        );

        if !required_actions.contains(&RequiredAction::ConfigurePasskey)
            && !(settings.passwordless_enabled
                && settings.passkey_enabled
                && self
                    .step_requires(user.id, &scope, RequiredAction::ConfigurePasskey, None)
                    .await?)
        {
            warn!(
                user_id = %user.id,
                "Refused passkey enrolment: user carries no ConfigurePasskey required action"
            );
            return Err(CoreError::Forbidden(
                "passkey enrollment was not requested for this user".to_string(),
            ));
        }

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let webauthn = build_webauthn_client(input.rp_info)?;

        let mut auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        // `webauthn_challenge_issued_at` was already being written on every challenge but
        // never read, so a challenge stayed valid for the whole life of the auth session.
        let issued_at = auth_session
            .webauthn_challenge_issued_at
            .ok_or(CoreError::WebAuthnMissingChallenge)?;

        if Utc::now() - issued_at > Duration::minutes(WEBAUTHN_CHALLENGE_TTL_MINUTES) {
            warn!(user_id = %user.id, "Refused passkey enrolment: registration challenge is stale");
            return Err(CoreError::WebAuthnChallengeFailed);
        }

        // Claim the challenge before verifying it, as the sign-in assertions
        // and the account page do: of two concurrent confirmations only one
        // can store the passkey (and record it).
        let challenge = self
            .auth_session_repository
            .take_webauthn_challenge(auth_session.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;
        auth_session.webauthn_challenge = None;
        let passkey = match challenge {
            Some(WebAuthnChallenge::Registration(ref pk)) => webauthn
                .finish_passkey_registration(&input.credential, pk)
                .map_err(|e| {
                    debug!("Failed to complete passkey registration: {e:?}");
                    CoreError::Invalid
                }),
            _ => Err(CoreError::Invalid),
        }?;
        let key = AuthenticationFactor::webauthn(
            webauthn_rs::prelude::Credential::from(passkey.clone()).backup_eligible,
        );

        let credential = self
            .credential_repository
            .create_webauthn_credential(user.id, passkey)
            .await
            .map_err(|_| CoreError::InternalServerError)?;
        self.security_event_repository
            .store_event(crate::domain::credential::passkey_enrolled_event(
                user.realm_id,
                user.id,
                credential.id,
                "sign_in",
            ))
            .await
            .map_err(|err| warn!(user_id = %user.id, "Failed to store a CredentialCreated security event: {err}"))
            .ok();

        // Clearing the action is what closes the enrolment window checked above, so a
        // failure here is worth a trace rather than being swallowed outright.
        if let Err(e) = self
            .user_required_action_repository
            .remove_required_action(user.id, RequiredAction::ConfigurePasskey)
            .await
            && !matches!(e, RequiredActionError::NotFound)
        {
            warn!(user_id = %user.id,
                    "Failed to remove ConfigurePasskey required action after passkey enrolment: {e:?}");
        }

        self.record_factor(&mut auth_session, user.id, key).await?;

        let progress = self
            .progress_login(
                LoginStep {
                    session_code: &input.session_code,
                    webapp_base_url: &input.webapp_base_url,
                    second_factor_verified: input.second_factor_verified,
                },
                user.id,
                &scope,
                &[RequiredAction::ConfigurePasskey],
            )
            .await?;

        Ok(WebAuthnValidatePublicKeyOutput { progress })
    }

    async fn webauthn_public_key_request_options(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyRequestOptionsInput,
    ) -> Result<WebAuthnPublicKeyRequestOptionsOutput, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("is not user".to_string()));
        }

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        let webauthn = build_webauthn_client(input.rp_info)?;

        let creds = self
            .credential_repository
            .get_webauthn_public_key_credentials(user.get().id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let creds = creds
            .into_iter()
            .map(|v|
                match v.credential_data {
                    CredentialData::WebAuthn {credential} => {
                        Ok(Passkey::from(*credential))
                    },
                    _ => {
                        error!("A Webauthn credential doesn't hold WebAuthn credential data ! Something went wrong during creation...");
                        Err(CoreError::InternalServerError)
                    }
                }
            )
            .collect::<Result<Vec<Passkey>, CoreError>>()?;

        let (rcr, pa) = webauthn.start_passkey_authentication(&creds).map_err(|e| {
            error!("Failed to generate webauthn challenge: {e:?}");
            CoreError::InternalServerError
        })?;

        let _ = self
            .auth_session_repository
            .save_webauthn_challenge(auth_session.id, WebAuthnChallenge::Authentication(pa))
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        Ok(WebAuthnPublicKeyRequestOptionsOutput(rcr))
    }

    async fn webauthn_public_key_authenticate(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyAuthenticateInput,
    ) -> Result<WebAuthnPublicKeyAuthenticateOutput, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("is not user".to_string()));
        }

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let mut auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        let webauthn = build_webauthn_client(input.rp_info)?;

        let now = Utc::now();
        if auth_session.authenticated
            || auth_session.code.is_some()
            || auth_session.expires_at <= now
        {
            return Err(CoreError::InvalidSession);
        }
        let issued_at = auth_session
            .webauthn_challenge_issued_at
            .ok_or(CoreError::WebAuthnMissingChallenge)?;
        if issued_at > now || now - issued_at > Duration::minutes(WEBAUTHN_CHALLENGE_TTL_MINUTES) {
            return Err(CoreError::WebAuthnChallengeFailed);
        }
        let challenge = self
            .auth_session_repository
            .take_webauthn_challenge(auth_session.id)
            .await?;
        let auth_result = match challenge {
            Some(WebAuthnChallenge::Authentication(ref pa)) => webauthn
                .finish_passkey_authentication(&input.credential, pa)
                .map_err(|e| {
                    error!("Error during webauthn verification: {e:?}");
                    CoreError::WebAuthnChallengeFailed
                }),
            _ => Err(CoreError::WebAuthnMissingChallenge),
        }?;

        // The action bearer identifies the account, but does not prove that the
        // signing credential belongs to it. The challenge may have been created
        // under a different bearer: bind the verified credential explicitly.
        if self
            .credential_repository
            .get_webauthn_credential_by_credential_id_and_user(
                auth_result.cred_id().as_slice(),
                &user,
            )
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .is_none()
        {
            return Err(CoreError::WebAuthnUnknownCredential);
        }

        if auth_result.needs_update() {
            let _ = self
                .credential_repository
                .update_webauthn_credential(&user, &auth_result)
                .await
                .map_err(|e| {
                    debug!("{e:?}");
                    CoreError::InternalServerError
                })?;
        }

        if !auth_result.user_verified() {
            return Err(CoreError::WebAuthnChallengeFailed);
        }

        self.record_factor(
            &mut auth_session,
            user.get().id,
            AuthenticationFactor::webauthn(auth_result.backup_eligible()),
        )
        .await?;
        let evidence = AuthenticationEvidence::new(AuthenticationProof::Passkey {
            credential: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(auth_result.cred_id().as_slice())),
            aaguid: None,
            uv: auth_result.user_verified(),
        });
        self.auth_session_repository
            .record_authentication(auth_session.id, user.get().id, evidence.clone())
            .await?;
        auth_session.auth_evidence = Some(evidence);
        auth_session.user_id = Some(user.get().id);

        let (login_url, sso_session) = self
            .store_auth_code_and_generate_login_url(
                &auth_session,
                user.get().id,
                &scope,
                &[],
                &input.webapp_base_url,
            )
            .await?
            .into_parts();

        Ok(WebAuthnPublicKeyAuthenticateOutput {
            login_url,
            sso_session,
        })
    }

    async fn passkey_request_options(
        &self,
        input: PasskeyRequestOptionsInput,
    ) -> Result<WebAuthnPublicKeyRequestOptionsOutput, CoreError> {
        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        if input.related_origin.is_some() && input.username.is_some() {
            error!("A related origin challenge must be discoverable");
            return Err(CoreError::InternalServerError);
        }

        let webauthn = build_webauthn_client(input.rp_info)?;

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        if let Some(username) = input.username {
            // Non-discoverable: we know the user, fetch their passkeys
            let user = self
                .user_repository
                .find_by_username(username, scope.id())
                .await?
                .filter(|user| user.realm_id == scope.id())
                .ok_or(CoreError::WebAuthnUnknownUser)?;

            let creds = self
                .credential_repository
                .get_webauthn_public_key_credentials(user.id)
                .await
                .map_err(|_| CoreError::InternalServerError)?;

            let creds = creds
                .into_iter()
                .map(|v| match v.credential_data {
                    CredentialData::WebAuthn { credential } => Ok(Passkey::from(*credential)),
                    _ => {
                        error!("A WebAuthn credential doesn't hold WebAuthn credential data");
                        Err(CoreError::InternalServerError)
                    }
                })
                .collect::<Result<Vec<Passkey>, CoreError>>()?;

            if creds.is_empty() {
                warn!(realm_id = ?scope.id(), user_id = %user.id,
                    "Passkey options refused: account has no passkey credentials");
                return Err(CoreError::WebAuthnUnknownUser);
            }

            let (rcr, pa) = webauthn.start_passkey_authentication(&creds).map_err(|e| {
                error!("Failed to start passkey authentication: {e:?}");
                CoreError::InternalServerError
            })?;

            self.auth_session_repository
                .save_webauthn_challenge(
                    auth_session.id,
                    WebAuthnChallenge::AuthenticationForUser {
                        user_id: user.id,
                        authentication: pa,
                    },
                )
                .await
                .map_err(|_| CoreError::InternalServerError)?;

            Ok(WebAuthnPublicKeyRequestOptionsOutput(rcr))
        } else {
            // Discoverable: no user provided, browser will propose available passkeys
            let (rcr, da) = webauthn.start_discoverable_authentication().map_err(|e| {
                error!("Failed to start discoverable authentication: {e:?}");
                CoreError::InternalServerError
            })?;

            let challenge = match input.related_origin {
                Some(origin) => WebAuthnChallenge::DiscoverableAuthenticationForOrigin {
                    origin,
                    authentication: da,
                },
                None => WebAuthnChallenge::DiscoverableAuthentication(da),
            };
            self.auth_session_repository
                .save_webauthn_challenge(auth_session.id, challenge)
                .await
                .map_err(|_| CoreError::InternalServerError)?;

            Ok(WebAuthnPublicKeyRequestOptionsOutput(rcr))
        }
    }

    async fn passkey_authenticate(
        &self,
        input: PasskeyAuthenticateInput,
    ) -> Result<PasskeyAuthenticateOutput, CoreError> {
        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let webauthn = build_webauthn_client(input.rp_info.clone())?;

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let auth_session = auth_session
            .in_realm(&scope)
            .map_err(|_| CoreError::SessionNotFound)?
            .into_inner();

        let now = Utc::now();
        if auth_session.authenticated
            || auth_session.code.is_some()
            || auth_session.expires_at <= now
        {
            return Err(CoreError::InvalidSession);
        }
        let issued_at = auth_session
            .webauthn_challenge_issued_at
            .ok_or(CoreError::WebAuthnMissingChallenge)?;
        if issued_at > now || now - issued_at > Duration::minutes(WEBAUTHN_CHALLENGE_TTL_MINUTES) {
            return Err(CoreError::WebAuthnChallengeFailed);
        }
        let webauthn_challenge = self
            .auth_session_repository
            .take_webauthn_challenge(auth_session.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;
        let (auth_result, user) = match webauthn_challenge {
            Some(WebAuthnChallenge::AuthenticationForUser {
                user_id,
                ref authentication,
            }) => {
                let auth_result = webauthn
                    .finish_passkey_authentication(&input.credential, authentication)
                    .map_err(|e| {
                        error!("Error during username-assisted passkey authentication: {e:?}");
                        passkey_assertion_error(e)
                    })?;

                // WebAuthn §7.2: when the account was identified before the
                // ceremony, userHandle is optional, but must match if supplied.
                if input
                    .credential
                    .get_user_unique_id()
                    .is_some_and(|handle| handle != user_id.as_bytes())
                {
                    return Err(CoreError::WebAuthnUnknownCredential);
                }
                let (user, _) = self
                    .resolve_webauthn_credential(
                        auth_result.cred_id().as_slice(),
                        user_id.as_bytes(),
                        &scope,
                    )
                    .await?;
                (auth_result, user)
            }
            Some(WebAuthnChallenge::Authentication(ref pa)) => {
                let auth_result = webauthn
                    .finish_passkey_authentication(&input.credential, pa)
                    .map_err(|e| {
                        error!("Error during passkey authentication: {e:?}");
                        passkey_assertion_error(e)
                    })?;

                let user_handle = input
                    .credential
                    .get_user_unique_id()
                    .ok_or(CoreError::WebAuthnUnknownCredential)?;

                let (user, _) = self
                    .resolve_webauthn_credential(
                        auth_result.cred_id().as_slice(),
                        user_handle,
                        &scope,
                    )
                    .await
                    .inspect_err(|e| {
                        warn!(
                            "Refused passkey authentication: the signing credential does not belong to the claimed user handle: {e:?}"
                        )
                    })?;

                (auth_result, user)
            }
            Some(WebAuthnChallenge::DiscoverableAuthenticationForOrigin {
                origin,
                authentication: da,
            }) => {
                let webauthn = build_webauthn_client_for(input.rp_info.clone(), Some(&origin))?;
                self.finish_discoverable_passkey(&webauthn, &input.credential, da, &scope)
                    .await?
            }
            Some(WebAuthnChallenge::DiscoverableAuthentication(da)) => {
                self.finish_discoverable_passkey(&webauthn, &input.credential, da, &scope)
                    .await?
            }
            _ => return Err(CoreError::WebAuthnMissingChallenge),
        };

        if auth_result.needs_update() {
            let _ = self
                .credential_repository
                .update_webauthn_credential(&user, &auth_result)
                .await
                .map_err(|e| {
                    debug!("{e:?}");
                    CoreError::InternalServerError
                })?;
        }

        if !auth_result.user_verified() {
            return Err(CoreError::WebAuthnInvalidAssertion);
        }

        let evidence = AuthenticationEvidence::new(AuthenticationProof::Passkey {
            credential: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(auth_result.cred_id().as_slice())),
            aaguid: None,
            uv: auth_result.user_verified(),
        });
        self.auth_session_repository
            .record_authentication(auth_session.id, user.get().id, evidence.clone())
            .await?;
        let mut auth_session = auth_session;
        auth_session.auth_evidence = Some(evidence);
        auth_session.user_id = Some(user.get().id);

        self.record_remember_me(&mut auth_session, input.remember_me)
            .await?;
        self.record_factor(
            &mut auth_session,
            user.get().id,
            AuthenticationFactor::webauthn(auth_result.backup_eligible()),
        )
        .await?;

        // A user-verified passkey is already a second factor, so it answers the
        // OTP challenge. Required actions still block the login.
        if let Some(PendingAuthStep::RequiredActions(actions)) = self
            .pending_auth_step_for(user.get().id, &scope, &[], Some(&auth_session))
            .await?
        {
            return Ok(PasskeyAuthenticateOutput {
                pending_actions: actions,
                user_id: user.get().id,
                session_code: auth_session.id,
                second_factor_verified: true,
                login_url: String::new(),
                sso_session: None,
                completed: false,
            });
        }

        let finish = self
            .complete_login(&auth_session, user.get().id, &scope, &input.webapp_base_url)
            .await?;
        let completed = matches!(finish, LoginFinish::Completed { .. });
        let (login_url, sso_session) = finish.into_parts();

        Ok(PasskeyAuthenticateOutput {
            pending_actions: vec![],
            user_id: user.get().id,
            session_code: auth_session.id,
            second_factor_verified: true,
            login_url,
            sso_session,
            completed,
        })
    }

    async fn challenge_otp(
        &self,
        identity: Identity,
        input: ChallengeOtpInput,
    ) -> Result<ChallengeOtpOutput, CoreError> {
        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;

        let user = match identity {
            Identity::User(user) => user,
            _ => return Err(CoreError::Forbidden("is not user".to_string())),
        };

        let scope = RealmScope::from_realm(
            self.realm_repository
                .get_by_id(user.realm_id)
                .await?
                .ok_or(CoreError::InvalidRealm)?,
        );

        let mut auth_session = self.login_of(session_code, &scope).await?;

        let user_credentials = self
            .credential_repository
            .get_credentials_by_user_id(user.id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?;

        let otp_credential = user_credentials
            .iter()
            .find(|cred| cred.credential_type == CredentialType::Otp)
            .ok_or_else(|| {
                CoreError::TotpVerificationFailed("user has not OTP configured".to_string())
            })?;

        let user = self
            .user_repository
            .get_by_id(user.id)
            .await?
            .in_realm(&scope)?
            .into_inner();

        let now = Utc::now();
        if user.is_locked(now) {
            warn!(user_id = %user.id, "Refused an OTP challenge: the account is locked");
            return Err(CoreError::AccountLocked);
        }

        let secret = TotpSecret::from_base32(&otp_credential.secret_data);

        let flow_id = auth_session.compass_flow_id.map(FlowId);
        let is_valid = verify(&secret, &input.code)?;

        if !is_valid {
            warn!(user_id = %user.id, "Refused an OTP challenge: invalid code");
            self.flow_recorder.record_step(
                flow_id,
                FlowStepName::MfaChallenge,
                StepOutcome::failure("invalid_otp_code".to_string()),
            );

            let settings = self
                .realm_repository
                .get_realm_settings(scope.id())
                .await
                .ok()
                .flatten();
            let threshold = settings.as_ref().map(|s| s.lockout_threshold).unwrap_or(10);
            let duration = settings
                .as_ref()
                .map(|s| s.lockout_duration_seconds)
                .unwrap_or(900);

            if let Err(e) = self
                .user_repository
                .increment_failed_login_attempts(
                    user.id,
                    threshold,
                    now + Duration::seconds(duration as i64),
                )
                .await
            {
                error!(user_id = %user.id, error = %e, "Failed to count a wrong OTP code toward the lockout");
            }

            return Err(CoreError::TotpVerificationFailed(
                "failed to verify OTP".to_string(),
            ));
        }

        self.flow_recorder.record_step(
            flow_id.clone(),
            FlowStepName::MfaChallenge,
            StepOutcome::success(),
        );

        let mut evidence = auth_session
            .auth_evidence
            .clone()
            .unwrap_or_else(|| AuthenticationEvidence::new(AuthenticationProof::Otp));
        evidence.otp_verified = true;
        // An OTP must never refresh the age of an earlier passkey proof.
        self.auth_session_repository
            .record_authentication(auth_session.id, user.id, evidence.clone())
            .await?;
        auth_session.auth_evidence = Some(evidence);
        auth_session.user_id = Some(user.id);

        if user.needs_lockout_reset() {
            self.user_repository
                .reset_failed_login_attempts(user.id)
                .await?;
        }

        self.record_factor(&mut auth_session, user.id, AuthenticationFactor::Otp)
            .await?;

        if let Some(PendingAuthStep::RequiredActions(actions)) = self
            .pending_auth_step_for(user.id, &scope, &[], Some(&auth_session))
            .await?
        {
            return Ok(ChallengeOtpOutput {
                progress: LoginProgress::ActionsPending(actions),
            });
        }

        let (login_url, sso_session) = self
            .complete_login(&auth_session, user.id, &scope, &input.webapp_base_url)
            .await?
            .into_parts();

        self.flow_recorder
            .record_step(flow_id, FlowStepName::Finalize, StepOutcome::success());

        Ok(ChallengeOtpOutput {
            progress: LoginProgress::Completed {
                login_url,
                sso_session,
            },
        })
    }

    async fn setup_otp(
        &self,
        identity: Identity,
        input: SetupOtpInput,
    ) -> Result<SetupOtpOutput, CoreError> {
        let user = match identity {
            Identity::User(user) => user,
            _ => return Err(CoreError::Forbidden("is not user".to_string())),
        };

        let secret = generate_secret()?;
        let otpauth_uri =
            generate_otpauth_uri(&input.issuer, user.email.as_deref().unwrap_or(""), &secret);
        let secret = secret.base32_encoded().to_string();

        // Handing the secret to the user is fine — they must type it into their
        // authenticator. What is not fine is taking it back from them on the next call,
        // so record it here and let `verify_otp` read it from this side of the wire.
        self.otp_enrollment_repository
            .start_enrollment(
                user.id,
                secret.clone(),
                Utc::now() + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES),
            )
            .await?;

        Ok(SetupOtpOutput {
            otpauth_uri,
            secret,
        })
    }

    async fn update_password(
        &self,
        identity: Identity,
        input: UpdatePasswordInput,
    ) -> Result<LoginProgress, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("is not user".to_string()));
        }

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;
        if scope.settings().is_some_and(|s| s.passwordless_enabled) {
            return Err(CoreError::Forbidden("Local passwords are disabled".into()));
        }

        let scoped_user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;
        let user = scoped_user.get();

        if !self
            .step_requires(user.id, &scope, RequiredAction::UpdatePassword, None)
            .await?
        {
            warn!(user_id = %user.id, "Refused a password update: no password update is due");
            return Err(CoreError::Forbidden(
                "no password update is due for this login".to_string(),
            ));
        }

        let policy = self
            .password_policy_repository
            .find_by_realm_id(scope.id().into())
            .await?
            .unwrap_or_else(|| PasswordPolicy::default(scope.id().into()));

        let email_local_buf = user
            .email
            .as_deref()
            .and_then(|e| e.split('@').next())
            .map(str::to_string);

        validator::validate(
            &input.value,
            &policy,
            Some(user.username.as_str()),
            email_local_buf.as_deref(),
        )
        .map_err(violations_to_core_error)?;

        let hash_result = self
            .hasher_repository
            .hash_password(&input.value)
            .await
            .map_err(|e| {
                error!(user_id = %user.id, error = %e, "update_password: hashing the new password failed");
                CoreError::HashPasswordError(e.to_string())
            })?;

        self.credential_repository
            .set_password_credential(user.id, hash_result, false)
            .await
            .map_err(|e| {
                error!(user_id = %user.id, error = ?e, "update_password: storing the password credential failed");
                CoreError::CreateCredentialError
            })?;

        match self
            .user_required_action_repository
            .remove_required_action(user.id, RequiredAction::UpdatePassword)
            .await
        {
            Ok(()) | Err(RequiredActionError::NotFound) => {}
            Err(e) => {
                error!(user_id = %user.id, error = ?e, "update_password: clearing the required action failed");
                return Err(CoreError::InternalServerError);
            }
        }

        self.token_revocation
            .revoke_all_user_access(user.id, scope.id().into())
            .await
            .map_err(|e| {
                error!(user_id = %user.id, error = ?e, "update_password: revoking the user's sessions failed");
                e
            })?;

        self.progress_login(
            LoginStep {
                session_code: &input.session_code,
                webapp_base_url: &input.webapp_base_url,
                second_factor_verified: input.second_factor_verified,
            },
            user.id,
            &scope,
            &[RequiredAction::UpdatePassword],
        )
        .await
    }

    async fn verify_otp(
        &self,
        identity: Identity,
        input: VerifyOtpInput,
    ) -> Result<VerifyOtpOutput, CoreError> {
        if !matches!(identity, Identity::User(_)) {
            return Err(CoreError::Forbidden("is not user".to_string()));
        }

        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;

        let user = self
            .user_repository
            .get_by_id(identity.id())
            .await?
            .in_realm(&scope)?;

        let existing_credentials = self
            .credential_repository
            .get_credentials_by_user_id(user.get().id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?;

        let existing_otp_credentials = existing_credentials
            .iter()
            .filter(|c| c.credential_type == CredentialType::Otp)
            .collect::<Vec<&Credential>>();

        let persisted_actions = self
            .user_required_action_repository
            .get_required_actions(user.get().id)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let session_code =
            Uuid::parse_str(&input.session_code).map_err(|_| CoreError::SessionCreateError)?;
        let mut login = self.login_of(session_code, &scope).await?;

        let configuration_asked = persisted_actions.contains(&RequiredAction::ConfigureOtp)
            || (existing_otp_credentials.is_empty()
                && self
                    .step_requires(
                        user.get().id,
                        &scope,
                        RequiredAction::ConfigureOtp,
                        Some(&login),
                    )
                    .await?);

        if !configuration_asked {
            warn!(
                user_id = %user.get().id,
                "Refused OTP enrolment: the server did not ask this login to configure OTP"
            );
            return Err(CoreError::Forbidden(
                "OTP configuration is not due for this login".to_string(),
            ));
        }

        // Single-use is enforced by the adapter's compare-and-swap, so a lost race or a
        // replay lands here as `None` exactly like an absent or expired enrolment.
        let enrollment = self
            .otp_enrollment_repository
            .consume_enrollment(user.get().id, Utc::now())
            .await?
            .ok_or_else(|| {
                warn!(user_id = %user.get().id, "Refused OTP enrolment: no live enrolment to claim");
                CoreError::TotpVerificationFailed(
                    "no pending OTP enrollment for this user".to_string(),
                )
            })?;

        let secret = TotpSecret::from_base32(&enrollment.secret);

        let is_valid = verify(&secret, &input.code)?;

        if !is_valid {
            error!(user_id = %user.get().id, "invalid OTP code");
            return Err(CoreError::TotpVerificationFailed(
                "failed to verify OTP".to_string(),
            ));
        }

        let credential_data = serde_json::json!({
          "subType": "totp",
          "digits": 6,
          "counter": 0,
          "period": 30,
          "algorithm": "HmacSha256",
        });

        let had_otp = !existing_otp_credentials.is_empty();

        for cred in existing_otp_credentials {
            self.credential_repository
                .delete_by_id(&user, cred.id)
                .await
                .map_err(|e| {
                    error!(
                        user_id = %user.get().id,
                        credential_id = %cred.id,
                        "Failed to delete existing OTP credential before re-enrollment: {e:?}"
                    );
                    CoreError::DeleteCredentialError
                })?;
        }

        self.credential_repository
            .create_custom_credential(
                user.get().id,
                "otp".to_string(),
                secret.base32_encoded().to_string(),
                input.label,
                credential_data,
            )
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        if let Err(e) = self
            .user_required_action_repository
            .remove_required_action(user.get().id, RequiredAction::ConfigureOtp)
            .await
        {
            warn!(
                user_id = %user.get().id,
                "Failed to remove ConfigureOtp required action after OTP setup: {e:?}"
            );
        }

        self.record_factor(&mut login, user.get().id, AuthenticationFactor::Otp)
            .await?;

        let progress = self
            .progress_login(
                LoginStep {
                    session_code: &input.session_code,
                    webapp_base_url: &input.webapp_base_url,
                    second_factor_verified: input.second_factor_verified || !had_otp,
                },
                user.get().id,
                &scope,
                &[RequiredAction::ConfigureOtp],
            )
            .await?;

        Ok(VerifyOtpOutput {
            message: "OTP verified successfully".to_string(),
            user_id: user.get().id,
            progress,
        })
    }

    async fn decline_provider_link(
        &self,
        realm_name: String,
        session_code: Uuid,
    ) -> Result<(), CoreError> {
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &realm_name).await?;
        self.magic_link_repository
            .decline_provider_link(scope.id().into(), session_code)
            .await
    }

    async fn generate_magic_link(&self, input: MagicLinkInput) -> Result<(), CoreError> {
        let Some(prepared) = self.prepare_magic_link(&input).await? else {
            return Ok(());
        };
        self.deliver_magic_link(input, prepared).await
    }

    async fn verify_magic_link(
        &self,
        input: VerifyMagicLinkInput,
    ) -> Result<VerifyMagicLinkOutput, CoreError> {
        let magic_link = self
            .magic_link_repository
            .get_by_token_id(input.magic_token_id)
            .await
            .inspect_err(|e| error!("Failed to retrieve magic link: {}", e))?
            .ok_or_else(|| {
                warn!(
                    "Magic link not found for token_id: {}",
                    input.magic_token_id
                );
                CoreError::InvalidMagicLink
            })?;

        // Use the session code stored at send time so that the user is redirected to
        // the correct client (e.g. an external React app) and not to the fallback
        // `security-admin-console` that would be created by the OAuth redirect loop.
        let session_code = magic_link.auth_session_code.ok_or_else(|| {
            warn!("Magic link has no associated auth session code");
            CoreError::SessionNotFound
        })?;

        if input.browser_session != Some(session_code) {
            warn!(
                "Magic link opened by a browser that does not hold the session it was requested from"
            );
            return Err(CoreError::MagicLinkBrowserMismatch);
        }

        // Fetch the auth session
        let mut auth_session = self
            .auth_session_repository
            .get_by_session_code(session_code)
            .await
            .inspect_err(|_| error!("Session not found for code: {}", session_code))
            .map_err(|_| CoreError::SessionNotFound)?
            .across_realms();

        let scope = RealmScope::from_realm(
            self.realm_repository
                .get_by_id(auth_session.realm_id)
                .await?
                .ok_or(CoreError::InvalidRealm)?,
        );

        let magic_link = Unscoped::new(magic_link)
            .in_realm(&scope)
            .map_err(|_| CoreError::InvalidMagicLink)?
            .into_inner();

        if magic_link.is_expired() {
            warn!("Magic link has expired");
            self.magic_link_repository
                .delete_by_token_id(magic_link.magic_token_id)
                .await
                .inspect_err(|e| error!("Failed to delete magic link : {}", e))
                .map_err(|_| CoreError::InternalServerError)?;
            return Err(CoreError::MagicLinkExpired);
        }
        let is_valid = self
            .hasher_repository
            .verify_magic_token(&input.magic_token, &magic_link.magic_token_hash)
            .await
            .map_err(|e| {
                error!("Token verification failed: {}", e);
                CoreError::InternalServerError
            })?;
        if !is_valid {
            warn!("Magic token verification failed");
            let _ = self
                .magic_link_repository
                .delete_by_token_id(magic_link.magic_token_id)
                .await
                .inspect_err(|e| {
                    warn!(
                        "Failed to delete magic link after failed verification: {}",
                        e
                    )
                });
            return Err(CoreError::InvalidMagicLink);
        }

        if auth_session.expires_at <= Utc::now() || auth_session.authenticated {
            return Err(CoreError::InvalidSession);
        }
        // Consume once before issuing any continuation or authorization code. The
        // repository verifies the email captured at send time, never a changed address.
        let consumed = self
            .magic_link_repository
            .consume(magic_link.magic_token_id)
            .await?
            .ok_or(CoreError::InvalidMagicLink)?;
        let user_id = consumed.user_id;
        if consumed.account_created {
            match self
                .user_repository
                .get_by_id(user_id)
                .await
                .and_then(|user| user.in_realm(&scope))
            {
                Ok(user) => self.admission.record_account_created(user.get()).await,
                Err(err) => warn!(
                    user_id = %user_id,
                    "Failed to load an account an email link created, for its audit event: {err}"
                ),
            }
        }
        self.record_factor(&mut auth_session, user_id, AuthenticationFactor::MagicLink)
            .await?;
        let evidence = AuthenticationEvidence::new(AuthenticationProof::EmailLink);
        self.auth_session_repository
            .record_authentication(auth_session.id, user_id, evidence.clone())
            .await?;
        auth_session.auth_evidence = Some(evidence);
        auth_session.user_id = Some(user_id);

        match self
            .user_required_action_repository
            .remove_required_action(user_id, RequiredAction::VerifyEmail)
            .await
        {
            Ok(()) | Err(RequiredActionError::NotFound) => {}
            Err(_) => return Err(CoreError::InternalServerError),
        }
        if auth_session.auth_requirements.is_some() {
            self.admission
                .check_authentication_requirements(&auth_session, user_id)
                .await?;
        }
        self.note_email_link_browser(&scope, user_id, &input).await;

        let pending = self
            .pending_auth_step_for(
                user_id,
                &scope,
                &[RequiredAction::VerifyEmail],
                Some(&auth_session),
            )
            .await?;
        let needs_otp = self
            .credential_repository
            .get_credentials_by_user_id(user_id)
            .await
            .map_err(|_| CoreError::GetUserCredentialsError)?
            .iter()
            .any(|credential| credential.credential_type == CredentialType::Otp);
        if needs_otp {
            return Ok(VerifyMagicLinkOutput {
                pending_actions: vec![],
                user_id,
                session_code,
                second_factor_verified: false,
                login_url: String::new(),
                sso_session: None,
            });
        }

        let pending_actions = match pending {
            Some(PendingAuthStep::RequiredActions(actions)) => actions,
            Some(PendingAuthStep::OtpChallenge) => vec![],
            None if self.passkey_offer_for(user_id, &scope).await? => {
                vec![RequiredAction::ConfigurePasskey]
            }
            None => {
                let (login_url, sso_session) = self
                    .complete_login(&auth_session, user_id, &scope, &input.webapp_base_url)
                    .await?
                    .into_parts();
                return Ok(VerifyMagicLinkOutput {
                    pending_actions: vec![],
                    user_id,
                    session_code,
                    second_factor_verified: false,
                    login_url,
                    sso_session,
                });
            }
        };
        Ok(VerifyMagicLinkOutput {
            pending_actions,
            user_id,
            session_code,
            second_factor_verified: false,
            login_url: String::new(),
            sso_session: None,
        })
    }

    async fn request_password_reset(
        &self,
        input: RequestPasswordResetInput,
    ) -> Result<(), CoreError> {
        let scope = RealmScope::resolve(self.realm_repository.as_ref(), &input.realm_name).await?;
        let realm = scope.realm();

        let settings = self
            .realm_repository
            .get_realm_settings(realm.id)
            .await
            .map_err(|_| CoreError::InternalServerError)?
            .ok_or(CoreError::NotFound)?;

        if settings.passwordless_enabled || !settings.forgot_password_enabled {
            return Err(CoreError::Forbidden(
                "Password reset is not enabled for this realm".to_string(),
            ));
        }

        if let Err(limit) = self.email_limits.reserve(realm.id.into(), &input.email) {
            let _ = self.security_event_repository.store_event(
                SecurityEvent::without_actor(realm.id, SecurityEventType::EmailNotSent, EventStatus::Failure)
                    .with_details(serde_json::json!({"reason": "email_rate_limited", "dimension": limit.dimension, "recipient_hash": recipient_hash_hex(&input.email), "email_type": "password_reset"}))
            ).await.inspect_err(|e| warn!("Failed to record email limit event: {e}"));
            return Ok(());
        }
        let user = match self
            .user_repository
            .get_by_email(&input.email, realm.id)
            .await
        {
            Ok(Some(user)) => user,
            Ok(None) => {
                warn!("User not found for password reset request");
                return Ok(()); // Don't leak email existence
            }
            Err(e) => {
                error!("Failed to look up user during password reset: {}", e);
                return Ok(());
            }
        };

        // Rate limit: max 3 active tokens per user
        let active_count = self
            .password_reset_token_repository
            .count_active_by_user_id(user.id)
            .await?;

        if active_count >= 3 {
            warn!("Too many active password reset tokens for user {}", user.id);
            return Ok(());
        }

        // Cleanup expired tokens
        self.password_reset_token_repository
            .cleanup_expired()
            .await?;

        let token_id = generate_uuid_v7();
        let raw_token = generate_random_token();
        let token_hash = self
            .hasher_repository
            .hash_magic_token(&raw_token)
            .await
            .map_err(|_| CoreError::InternalServerError)?;

        let ttl_minutes = 30i64;
        let expires_at = Utc::now() + Duration::minutes(ttl_minutes);

        let auth_session_code = input
            .session_code
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());

        let prt = PasswordResetToken {
            id: generate_uuid_v7(),
            user_id: user.id,
            realm_id: realm.id.into(),
            token_id,
            token_hash: token_hash.hash,
            created_at: Utc::now(),
            expires_at,
            auth_session_code,
        };

        self.password_reset_token_repository.create(&prt).await?;

        let template_id = realm
            .settings
            .as_ref()
            .and_then(|s| s.reset_password_template_id);

        match (
            template_id,
            self.smtp_config_repository.get_by_realm_id(realm.id).await,
        ) {
            (Some(tid), Ok(Some(smtp_config))) => {
                let reset_link = format!(
                    "{}/realms/{}/authentication/reset-password?token_id={}&token={}",
                    input.base_url, realm.name, token_id, raw_token
                );
                let body = format!(
                    "A password reset was requested for your account.\n\nClick the link below to reset your password:\n{reset_link}\n\nThis link expires in {ttl_minutes} minutes.\n\nIf you did not request this, please ignore this email.",
                );

                let rendered = self
                    .render_email_template(
                        &scope,
                        tid,
                        Some(&user),
                        input.user_agent.as_deref(),
                        &[
                            ("reset_link", reset_link.as_str()),
                            ("expiration", &format!("{ttl_minutes} minutes")),
                        ],
                        "Reset your password",
                    )
                    .await
                    .ok();
                let (subject, html_body) = rendered
                    .map(|(subject, html)| (subject, Some(html)))
                    .unwrap_or_else(|| ("Reset your password".to_string(), None));

                match self
                    .email_port
                    .send_email(
                        &smtp_config,
                        user.email.as_deref().unwrap_or(""),
                        &subject,
                        &body,
                        html_body,
                    )
                    .await
                {
                    Ok(()) => {
                        let _ = self
                            .security_event_repository
                            .store_event(
                                SecurityEvent::new(
                                    realm.id,
                                    SecurityEventType::EmailSent,
                                    EventStatus::Success,
                                    user.id,
                                )
                                .with_details(serde_json::json!({
                                    "template_id": tid.to_string(),
                                    "email_type": "reset_password",
                                    "user_id": user.id.to_string(),
                                })),
                            )
                            .await
                            .inspect_err(|e| warn!("Failed to log email sent event: {}", e));
                    }
                    Err(e) => {
                        warn!("Failed to send password reset email: {}", e);
                        let _ = self
                            .security_event_repository
                            .store_event(
                                SecurityEvent::new(
                                    realm.id,
                                    SecurityEventType::EmailNotSent,
                                    EventStatus::Failure,
                                    user.id,
                                )
                                .with_details(serde_json::json!({
                                    "reason": format!("Failed to send password reset email: {}", e),
                                    "email_type": "reset_password",
                                    "error_code": "SMTP_SEND_FAILED",
                                    "template_id": tid.to_string(),
                                    "user_id": user.id.to_string(),
                                })),
                            )
                            .await
                            .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
                    }
                }
            }
            (None, _) => {
                warn!(
                    "No reset password email template configured for realm {}",
                    realm.name
                );
                let _ = self
                    .security_event_repository
                    .store_event(
                        SecurityEvent::new(
                            realm.id,
                            SecurityEventType::EmailNotSent,
                            EventStatus::Failure,
                            user.id,
                        )
                        .with_details(serde_json::json!({
                            "reason": format!("No reset_password email template configured for realm {}", realm.name),
                            "email_type": "reset_password",
                            "error_code": "TEMPLATE_NOT_CONFIGURED",
                            "user_id": user.id.to_string(),
                        })),
                    )
                    .await
                    .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
            }
            (_, _) => {
                warn!("SMTP not configured for realm, logging password reset token instead");
                debug!(
                    "Password reset token_id: {}, token: {}",
                    token_id, raw_token
                );
                let _ = self
                    .security_event_repository
                    .store_event(
                        SecurityEvent::new(
                            realm.id,
                            SecurityEventType::EmailNotSent,
                            EventStatus::Failure,
                            user.id,
                        )
                        .with_details(serde_json::json!({
                            "reason": format!("SMTP not configured for realm {}", realm.name),
                            "email_type": "reset_password",
                            "error_code": "SMTP_NOT_CONFIGURED",
                            "user_id": user.id.to_string(),
                        })),
                    )
                    .await
                    .inspect_err(|e| warn!("Failed to log email not sent event: {}", e));
            }
        }

        // Log SeaWatch event
        let _ = self
            .security_event_repository
            .store_event(
                SecurityEvent::new(
                    realm.id,
                    SecurityEventType::PasswordResetRequested,
                    EventStatus::Success,
                    user.id,
                )
                .with_target("user".to_string(), user.id, None),
            )
            .await
            .inspect_err(|e| warn!("Failed to log password reset requested event: {}", e));

        Ok(())
    }

    async fn complete_password_reset(
        &self,
        input: CompletePasswordResetInput,
    ) -> Result<CompletePasswordResetOutput, CoreError> {
        // 1. Get token by token_id
        let prt = self
            .password_reset_token_repository
            .get_by_token_id(input.token_id)
            .await?
            .ok_or(CoreError::NotFound)?;

        // 2. Verify not expired + Argon2 verify
        if prt.is_expired() {
            self.password_reset_token_repository
                .delete_by_token_id(input.token_id)
                .await?;
            return Err(CoreError::ExpiredToken);
        }

        let is_valid = self
            .hasher_repository
            .verify_magic_token(&input.token, &prt.token_hash)
            .await
            .map_err(|e| {
                error!("Token verification failed: {}", e);
                CoreError::InternalServerError
            })?;

        if !is_valid {
            let _ = self
                .password_reset_token_repository
                .delete_by_token_id(input.token_id)
                .await;
            return Err(CoreError::InvalidToken);
        }

        // 3. Enforce password policy before applying the new credential.
        let policy = self
            .password_policy_repository
            .find_by_realm_id(prt.realm_id)
            .await?
            .unwrap_or_else(|| PasswordPolicy::default(prt.realm_id));

        let scope = RealmScope::from_realm(
            self.realm_repository
                .get_by_id(prt.realm_id.into())
                .await?
                .ok_or(CoreError::InvalidRealm)?,
        );
        let settings = self
            .realm_repository
            .get_realm_settings(scope.id())
            .await?
            .ok_or(CoreError::InvalidRealm)?;
        if settings.passwordless_enabled {
            return Err(CoreError::Forbidden("Local passwords are disabled".into()));
        }

        // Look up user context for the common-password check (username/email match).
        let target_user = self
            .user_repository
            .get_by_id(prt.user_id)
            .await
            .ok()
            .in_realm(&scope)?;

        let (username_buf, email_local_buf);
        let (username_ref, email_local_ref) = if let Some(ref u) = target_user {
            username_buf = u.get().username.clone();
            email_local_buf = u
                .get()
                .email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .map(str::to_string);
            (Some(username_buf.as_str()), email_local_buf.as_deref())
        } else {
            (None, None)
        };

        validator::validate(&input.new_password, &policy, username_ref, email_local_ref)
            .map_err(violations_to_core_error)?;

        let hash_result = self
            .hasher_repository
            .hash_password(&input.new_password)
            .await
            .map_err(|e| {
                error!(user_id = %prt.user_id, error = %e, "complete_password_reset: hashing the new password failed");
                CoreError::HashPasswordError(e.to_string())
            })?;

        self.credential_repository
            .set_password_credential(prt.user_id, hash_result, false)
            .await
            .map_err(|e| {
                error!(user_id = %prt.user_id, error = ?e, "complete_password_reset: storing the password credential failed");
                CoreError::CreateCredentialError
            })?;

        let user_id = prt.user_id;
        let realm_id = prt.realm_id;
        let auth_session_code = prt.auth_session_code;

        // 5. Delete all reset tokens for this user
        self.password_reset_token_repository
            .delete_all_by_user_id(user_id)
            .await?;

        // 6. Remove UpdatePassword from required_actions if present
        let _ = self
            .user_required_action_repository
            .remove_required_action(user_id, RequiredAction::UpdatePassword)
            .await
            .inspect_err(|e| warn!("Failed to remove UpdatePassword required action: {}", e));

        self.token_revocation
            .revoke_all_user_access(user_id, realm_id)
            .await?;

        let realm_id_typed: RealmId = realm_id.into();

        // 7. Log SeaWatch PasswordResetCompleted
        let _ = self
            .security_event_repository
            .store_event(
                SecurityEvent::new(
                    realm_id_typed,
                    SecurityEventType::PasswordResetCompleted,
                    EventStatus::Success,
                    user_id,
                )
                .with_target("user".to_string(), user_id, None),
            )
            .await
            .inspect_err(|e| warn!("Failed to log password reset completed event: {}", e));

        // 8. Emit webhook auth.reset_password
        let _ = self
            .webhook_repository
            .notify(
                realm_id_typed,
                WebhookPayload::new(WebhookTrigger::AuthResetPassword, user_id, None::<()>),
            )
            .await
            .inspect_err(|e| warn!("Failed to emit password reset webhook: {}", e));

        let login_url = if let Some(session_code) =
            auth_session_code.filter(|code| input.browser_session == Some(*code))
        {
            match self
                .auth_session_repository
                .get_by_session_code(session_code)
                .await
            {
                Ok(auth_session) => match auth_session.in_realm(&scope) {
                    Ok(auth_session) => {
                        match self
                            .store_auth_code_and_generate_login_url(
                                auth_session.get(),
                                user_id,
                                &scope,
                                &[],
                                &input.webapp_base_url,
                            )
                            .await
                        {
                            Ok(finish) => Some(finish.into_parts()),
                            Err(e) => {
                                warn!(
                                    "Failed to generate login URL after password reset, falling back to console: {}",
                                    e
                                );
                                None
                            }
                        }
                    }
                    Err(_) => None,
                },
                Err(_) => {
                    // Session might have expired or been purged between request and completion.
                    // Falling back to console-login is safer than returning a 500 here.
                    None
                }
            }
        } else {
            None
        };

        let (login_url, sso_session) = match login_url {
            Some((login_url, sso_session)) => (Some(login_url), sso_session),
            None => (None, None),
        };

        Ok(CompletePasswordResetOutput {
            user_id,
            realm_id,
            login_url,
            sso_session,
        })
    }

    async fn verify_reset_token(&self, input: VerifyResetTokenInput) -> Result<(), CoreError> {
        let prt = self
            .password_reset_token_repository
            .get_by_token_id(input.token_id)
            .await?
            .ok_or(CoreError::NotFound)?;

        if prt.is_expired() {
            self.password_reset_token_repository
                .delete_by_token_id(input.token_id)
                .await?;
            return Err(CoreError::ExpiredToken);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_codes_match_the_rfc_6238_sha1_vectors() {
        let secret = b"12345678901234567890";
        for (time, expected) in [
            (59_u64, 94_287_082_u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ] {
            assert_eq!(generate_totp_code(secret, time / 30, 8).unwrap(), expected);
        }
    }
    use crate::domain::{
        authentication::{
            entities::{AuthProtocol, AuthenticationError},
            ports::{MockAuthSessionRepository, MockLoginAdmissionPort, MockSsoSessionPort},
        },
        common::{email::MockEmailPort, services::tests::create_test_realm_with_name},
        credential::{entities::CredentialError, ports::MockCredentialRepository},
        email_template::ports::MockEmailTemplateRepository,
        password_policy::repository::MockPasswordPolicyRepository,
        realm::ports::{MockRealmRepository, MockSmtpConfigRepository},
        seawatch::ports::MockSecurityEventRepository,
        session::ports::MockTokenRevocationPort,
        trident::{
            entities::MagicLink,
            ports::{
                MockMagicLinkRepository, MockOtpEnrollmentRepository,
                MockPasswordResetTokenRepository, MockRecoveryCodeRepository, OtpEnrollment,
            },
        },
        user::ports::{
            MockUserRepository, MockUserRequiredActionRepository, MockUserRoleRepository,
        },
        webhook::ports::MockWebhookRepository,
    };
    use base64::prelude::BASE64_URL_SAFE_NO_PAD;
    use chrono::DateTime;
    use ferriskey_domain::elevation::ports::MockElevationRepository;
    use ferriskey_domain::realm::{Realm, RealmSetting};
    use ferriskey_security::crypto::{entities::HashResult, ports::MockHasherRepository};
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha256};
    use signature::Signer;
    use std::sync::Mutex;
    use webauthn_rs::prelude::Credential as WebAuthnCredential;

    #[derive(Debug, Clone)]
    struct NoopTemplateRenderer;

    impl TemplateRenderer for NoopTemplateRenderer {
        fn render_to_intermediate(
            &self,
            _structure: &serde_json::Value,
        ) -> Result<String, CoreError> {
            Ok(String::new())
        }

        fn sanitize_structure(
            &self,
            structure: &serde_json::Value,
        ) -> Result<serde_json::Value, CoreError> {
            Ok(structure.clone())
        }

        fn render_to_html(&self, _intermediate: &str) -> Result<String, CoreError> {
            Ok(String::new())
        }

        fn parse_intermediate(&self, _intermediate: &str) -> Result<serde_json::Value, CoreError> {
            Ok(serde_json::json!({"children": []}))
        }
    }

    type TestTridentService = TridentServiceImpl<
        MockCredentialRepository,
        MockRecoveryCodeRepository,
        MockAuthSessionRepository,
        MockHasherRepository,
        MockUserRequiredActionRepository,
        MockMagicLinkRepository,
        MockUserRepository,
        MockRealmRepository,
        MockEmailPort,
        MockSmtpConfigRepository,
        MockPasswordResetTokenRepository,
        MockSecurityEventRepository,
        MockWebhookRepository,
        MockEmailTemplateRepository,
        NoopTemplateRenderer,
        MockPasswordPolicyRepository,
        MockOtpEnrollmentRepository,
        MockUserRoleRepository,
        MockTokenRevocationPort,
        MockSsoSessionPort,
        MockElevationRepository,
        MockLoginAdmissionPort,
    >;

    /// `(user_id, secret, expires_at)` as handed to `start_enrollment`.
    type CapturedEnrollment = Arc<Mutex<Option<(Uuid, String, DateTime<Utc>)>>>;

    struct TridentTestBuilder {
        recorded_evidence: Arc<Mutex<Vec<AuthenticationEvidence>>>,
        credential_repo: Arc<MockCredentialRepository>,
        recovery_code_repo: Arc<MockRecoveryCodeRepository>,
        auth_session_repo: Arc<MockAuthSessionRepository>,
        hasher_repo: Arc<MockHasherRepository>,
        user_required_action_repo: Arc<MockUserRequiredActionRepository>,
        magic_link_repo: Arc<MockMagicLinkRepository>,
        user_repo: Arc<MockUserRepository>,
        realm_repo: Arc<MockRealmRepository>,
        email_port: Arc<MockEmailPort>,
        smtp_config_repo: Arc<MockSmtpConfigRepository>,
        prt_repo: Arc<MockPasswordResetTokenRepository>,
        security_event_repo: Arc<MockSecurityEventRepository>,
        webhook_repo: Arc<MockWebhookRepository>,
        email_template_repo: Arc<MockEmailTemplateRepository>,
        template_renderer: Arc<NoopTemplateRenderer>,
        password_policy_repo: Arc<MockPasswordPolicyRepository>,
        otp_enrollment_repo: Arc<MockOtpEnrollmentRepository>,
        user_role_repo: Arc<MockUserRoleRepository>,
        token_revocation: Arc<MockTokenRevocationPort>,
        sso_session: Arc<MockSsoSessionPort>,
        elevation_repo: Arc<MockElevationRepository>,
        admission: Option<MockLoginAdmissionPort>,
        login_realm: Option<Realm>,
    }

    fn proceeding_admission() -> MockLoginAdmissionPort {
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .returning(|_| Box::pin(async { Ok(LoginAdmission::Proceed) }));
        admission
            .expect_account_passkey_rule()
            .returning(|_, _, _| Box::pin(async { Ok(PasskeyRule::NotApplicable) }));
        admission
    }

    impl TridentTestBuilder {
        fn new() -> Self {
            let recorded_evidence = Arc::new(Mutex::new(Vec::new()));
            let sink = recorded_evidence.clone();
            let mut sessions = MockAuthSessionRepository::new();
            sessions
                .expect_record_authentication()
                .returning(move |_, _, evidence| {
                    sink.lock().unwrap().push(evidence);
                    Box::pin(async { Ok(()) })
                });
            Self {
                recorded_evidence,
                credential_repo: Arc::new(MockCredentialRepository::new()),
                recovery_code_repo: Arc::new(MockRecoveryCodeRepository::new()),
                auth_session_repo: Arc::new(sessions),
                hasher_repo: Arc::new(MockHasherRepository::new()),
                user_required_action_repo: Arc::new(MockUserRequiredActionRepository::new()),
                magic_link_repo: Arc::new(MockMagicLinkRepository::new()),
                user_repo: Arc::new(MockUserRepository::new()),
                realm_repo: Arc::new(MockRealmRepository::new()),
                email_port: Arc::new(MockEmailPort::new()),
                smtp_config_repo: Arc::new(MockSmtpConfigRepository::new()),
                prt_repo: Arc::new(MockPasswordResetTokenRepository::new()),
                security_event_repo: Arc::new(MockSecurityEventRepository::new()),
                webhook_repo: Arc::new(MockWebhookRepository::new()),
                email_template_repo: Arc::new(MockEmailTemplateRepository::new()),
                template_renderer: Arc::new(NoopTemplateRenderer),
                password_policy_repo: Arc::new(MockPasswordPolicyRepository::new()),
                otp_enrollment_repo: Arc::new(MockOtpEnrollmentRepository::new()),
                user_role_repo: Arc::new(MockUserRoleRepository::new()),
                token_revocation: Arc::new(MockTokenRevocationPort::new()),
                sso_session: Arc::new(MockSsoSessionPort::new()),
                elevation_repo: Arc::new(MockElevationRepository::new()),
                admission: None,
                login_realm: None,
            }
        }

        fn with_admission(mut self, admission: MockLoginAdmissionPort) -> Self {
            self.admission = Some(admission);
            self
        }

        fn with_realm_and_user(mut self, realm: &Realm, user: &User) -> Self {
            self.login_realm = Some(realm.clone());
            let resolved = realm.clone();
            Arc::get_mut(&mut self.realm_repo)
                .unwrap()
                .expect_get_by_name()
                .returning(move |_| {
                    let realm = resolved.clone();
                    Box::pin(async move { Ok(Some(realm)) })
                });

            let owner = user.clone();
            Arc::get_mut(&mut self.user_repo)
                .unwrap()
                .expect_get_by_id()
                .returning(move |_| {
                    let user = owner.clone();
                    Box::pin(async move { Ok(Unscoped::new(user)) })
                });

            self
        }

        fn with_user_access_revoked(mut self, times: usize) -> Self {
            Arc::get_mut(&mut self.token_revocation)
                .unwrap()
                .expect_revoke_all_user_access()
                .times(times)
                .returning(|_, _| Box::pin(async { Ok(()) }));
            self
        }

        /// Fallbacks for the login lookups and factor writes most steps make;
        /// a test's own expectations, set earlier, are matched first.
        fn with_login_fallbacks(mut self) -> Self {
            let Some(repo) = Arc::get_mut(&mut self.auth_session_repo) else {
                return self;
            };
            if let Some(realm) = self.login_realm.clone() {
                repo.expect_get_by_session_code().returning(move |code| {
                    let session = auth_session_without_state(&realm, code);
                    Box::pin(async move { Ok(Unscoped::new(session)) })
                });
            }
            repo.expect_record_verified_factor()
                .returning(|_, _| Box::pin(async { Ok(()) }));
            self
        }

        fn build(self) -> TestTridentService {
            let builder = self.with_login_fallbacks();
            TridentServiceImpl::new(
                builder.credential_repo,
                builder.recovery_code_repo,
                builder.auth_session_repo,
                builder.hasher_repo,
                builder.user_required_action_repo,
                builder.magic_link_repo,
                builder.user_repo,
                builder.realm_repo,
                builder.email_port,
                builder.smtp_config_repo,
                builder.prt_repo,
                builder.security_event_repo,
                builder.webhook_repo,
                builder.email_template_repo,
                builder.template_renderer,
                builder.password_policy_repo,
                builder.otp_enrollment_repo,
                builder.user_role_repo,
                builder.token_revocation,
                builder.sso_session,
                builder.elevation_repo,
                Arc::new(builder.admission.unwrap_or_else(proceeding_admission)),
                FlowRecorder::disabled(),
            )
        }
    }

    fn create_test_realm_setting(realm_id: RealmId, forgot_password_enabled: bool) -> RealmSetting {
        let mut settings = RealmSetting::new(realm_id, Some("RS256".to_string()));
        settings.forgot_password_enabled = forgot_password_enabled;
        settings
    }

    fn create_test_user_with_email(
        realm: &crate::domain::realm::entities::Realm,
        email: &str,
    ) -> crate::domain::user::entities::User {
        crate::domain::common::services::tests::create_test_user_with_params_and_realm(
            realm,
            "testuser",
            email.to_string(),
            true,
        )
    }

    // ── generate_magic_link ─────────────────────────────────────────────

    /// A builder that walks `generate_magic_link` up to recording the
    /// remember-me choice on the auth session.
    fn magic_link_send_builder() -> TridentTestBuilder {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let mut settings = create_test_realm_setting(realm.id, false);
        settings.magic_link_enabled = true;
        let user = create_test_user_with_email(&realm, "user@example.com");

        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm.clone();
                Box::pin(async move { Ok(Some(r)) })
            });
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings.clone();
                Box::pin(async move { Ok(Some(s)) })
            });
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_email()
            .returning(move |_, _| {
                let u = user.clone();
                Box::pin(async move { Ok(Some(u)) })
            });
        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_cleanup_expired()
            .returning(|_| Box::pin(async { Ok(()) }));
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_magic_token()
            .returning(|_| {
                Box::pin(async {
                    Ok(crate::domain::crypto::HashResult::new(
                        "hash".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2id".to_string(),
                    ))
                })
            });
        builder
    }

    fn magic_link_input(session_code: Uuid) -> MagicLinkInput {
        MagicLinkInput {
            provider_link: None,
            realm_name: "test-realm".to_string(),
            email: "user@example.com".to_string(),
            base_url: "https://auth.example".to_string(),
            session_code: Some(session_code.to_string()),
            remember_me: false,
            user_agent: Some("Mozilla/5.0 (test)".to_string()),
            client_address: Some("198.51.100.7".to_string()),
        }
    }

    #[tokio::test]
    async fn known_and_unknown_magic_link_requests_share_template_and_delivery_without_creating_users()
     {
        for known in [false, true] {
            let mut builder = TridentTestBuilder::new();
            let mut realm = create_test_realm_with_name("test-realm");
            let mut settings = create_test_realm_setting(realm.id, false);
            settings.passwordless_enabled = true;
            settings.magic_link_enabled = true;
            settings.user_registration_enabled = true;
            let tid = Uuid::new_v4();
            settings.magic_link_template_id = Some(tid);
            realm.settings = Some(settings.clone());
            let user = create_test_user_with_email(&realm, "user@example.com");
            let user_id = user.id;
            let session_code = Uuid::new_v4();
            let session = auth_session_with_challenge_issued_at(&realm, session_code, None);
            let realm_id = realm.id;
            Arc::get_mut(&mut builder.realm_repo)
                .unwrap()
                .expect_get_by_name()
                .times(1)
                .returning(move |_| {
                    let r = realm.clone();
                    Box::pin(async move { Ok(Some(r)) })
                });
            Arc::get_mut(&mut builder.realm_repo)
                .unwrap()
                .expect_get_realm_settings()
                .times(1)
                .returning(move |_| {
                    let s = settings.clone();
                    Box::pin(async move { Ok(Some(s)) })
                });
            Arc::get_mut(&mut builder.auth_session_repo)
                .unwrap()
                .expect_get_by_session_code()
                .times(1)
                .returning(move |_| {
                    let a = session.clone();
                    Box::pin(async move { Ok(Unscoped::new(a)) })
                });
            Arc::get_mut(&mut builder.user_repo)
                .unwrap()
                .expect_get_by_email()
                .times(1)
                .returning(move |_, _| {
                    let u = known.then(|| user.clone());
                    Box::pin(async move { Ok(u) })
                });
            Arc::get_mut(&mut builder.user_repo)
                .unwrap()
                .expect_create_user()
                .never();
            Arc::get_mut(&mut builder.magic_link_repo)
                .unwrap()
                .expect_cleanup_expired()
                .times(1)
                .returning(|_| Box::pin(async { Ok(()) }));
            Arc::get_mut(&mut builder.hasher_repo)
                .unwrap()
                .expect_hash_magic_token()
                .times(1)
                .returning(|_| {
                    Box::pin(async {
                        Ok(HashResult::new(
                            "hash".into(),
                            "salt".into(),
                            1,
                            "test".into(),
                        ))
                    })
                });
            Arc::get_mut(&mut builder.auth_session_repo)
                .unwrap()
                .expect_set_remember_me()
                .times(1)
                .returning(|_, _| Box::pin(async { Ok(()) }));
            Arc::get_mut(&mut builder.magic_link_repo)
                .unwrap()
                .expect_create_magic_link()
                .times(1)
                .withf(move |uid, _, _, _, _, sid, email, provider| {
                    *uid == known.then_some(user_id)
                        && *sid == Some(session_code)
                        && email == "user@example.com"
                        && provider.is_none()
                })
                .returning(|_, _, _, _, _, _, _, _| Box::pin(async { Ok(()) }));
            Arc::get_mut(&mut builder.smtp_config_repo)
                .unwrap()
                .expect_get_by_realm_id()
                .times(1)
                .returning(move |_| {
                    Box::pin(async move {
                        Ok(Some(ferriskey_domain::realm::SmtpConfig {
                            id: Uuid::new_v4(),
                            realm_id: realm_id.into(),
                            host: "unused".into(),
                            port: 25,
                            username: String::new(),
                            password: String::new(),
                            from_email: "auth@example.com".into(),
                            from_name: "Auth".into(),
                            encryption: ferriskey_domain::realm::SmtpEncryption::None,
                            created_at: Utc::now(),
                            updated_at: Utc::now(),
                        }))
                    })
                });
            Arc::get_mut(&mut builder.email_template_repo)
                .unwrap()
                .expect_get_by_id()
                .times(1)
                .returning(move |_, _| {
                    Box::pin(async move {
                        Ok(Some(Unscoped::new(
                            crate::domain::email_template::entities::EmailTemplate {
                                id: tid,
                                realm_id: realm_id.into(),
                                name: "Sign in".into(),
                                email_type:
                                    crate::domain::email_template::entities::EmailType::MagicLink,
                                structure: serde_json::json!({}),
                                mjml: String::new(),
                                created_at: Utc::now(),
                                updated_at: Utc::now(),
                            },
                        )))
                    })
                });
            Arc::get_mut(&mut builder.email_port)
                .unwrap()
                .expect_send_email()
                .times(1)
                .withf(|_, email, subject, body, html| {
                    email == "user@example.com"
                        && subject == "Your magic link"
                        && body.contains("sign in or create your account")
                        && html.is_some()
                })
                .returning(|_, _, _, _, _| Box::pin(async { Ok(()) }));
            Arc::get_mut(&mut builder.security_event_repo)
                .unwrap()
                .expect_store_event()
                .times(1)
                .returning(|_| Box::pin(async { Ok(()) }));
            assert!(
                builder
                    .build()
                    .generate_magic_link(magic_link_input(session_code))
                    .await
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn a_passkey_only_account_is_emailed_a_refusal_and_never_a_link() {
        let session_code = Uuid::new_v4();
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_account_passkey_rule()
            .times(1)
            .withf(|_, _, before| before.is_none())
            .returning(|_, _, _| Box::pin(async { Ok(PasskeyRule::Required) }));
        let mut builder = magic_link_send_builder().with_admission(admission);
        Arc::get_mut(&mut builder.smtp_config_repo)
            .unwrap()
            .expect_get_by_realm_id()
            .times(1)
            .returning(|realm_id| {
                Box::pin(async move {
                    Ok(Some(ferriskey_domain::realm::SmtpConfig {
                        id: Uuid::new_v4(),
                        realm_id: realm_id.into(),
                        host: "unused".into(),
                        port: 25,
                        username: String::new(),
                        password: String::new(),
                        from_email: "auth@example.com".into(),
                        from_name: "Auth".into(),
                        encryption: ferriskey_domain::realm::SmtpEncryption::None,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                    }))
                })
            });
        // No create_magic_link and no set_remember_me expectation: the strict
        // doubles fail the test if a link or its session choice is written.
        Arc::get_mut(&mut builder.email_port)
            .unwrap()
            .expect_send_email()
            .times(1)
            .withf(|_, email, subject, body, html| {
                email == "user@example.com"
                    && subject == PASSKEY_REFUSAL_SUBJECT
                    && body.contains("From: 198.51.100.7")
                    && body.contains("no link was sent")
                    && !body.contains("magic-link?")
                    && html.is_none()
            })
            .returning(|_, _, _, _, _| Box::pin(async { Ok(()) }));
        Arc::get_mut(&mut builder.security_event_repo)
            .unwrap()
            .expect_store_event()
            .times(1)
            .withf(|event| {
                event
                    .details
                    .as_ref()
                    .and_then(|d| d.get("email_type"))
                    .and_then(|v| v.as_str())
                    == Some("passkey_required_refusal")
            })
            .returning(|_| Box::pin(async { Ok(()) }));
        assert!(
            builder
                .build()
                .generate_magic_link(magic_link_input(session_code))
                .await
                .is_ok()
        );
    }

    #[test]
    fn the_refusal_names_the_time_address_and_browser_without_a_link() {
        use chrono::TimeZone as _;
        let at = Utc.with_ymd_and_hms(2026, 11, 24, 11, 43, 0).unwrap();
        let body = passkey_refusal_body(
            at,
            Some("203.0.113.9"),
            Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Ladybird/1.0",
            ),
        );
        assert!(body.contains("When: 24 November 2026, 11:43 UTC"), "{body}");
        assert!(body.contains("From: 203.0.113.9"), "{body}");
        assert!(body.contains("Browser: Ladybird on macOS"), "{body}");
        assert!(!body.contains("http"), "{body}");
        let unknown = passkey_refusal_body(at, None, None);
        assert!(
            unknown.contains("From: an unknown address") && unknown.contains("Browser: unknown")
        );
    }

    #[test]
    fn browsers_are_named_by_their_own_marker_before_the_ones_they_imitate() {
        let cases = [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                "Edge on Windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "Chrome on macOS",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
                "Safari on macOS",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1",
                "Chrome on iPhone",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
                "Firefox on Linux",
            ),
            (
                "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            ("curl/8.7.1", "unknown"),
        ];
        for (ua, expected) in cases {
            assert_eq!(describe_browser(Some(ua)), expected, "{ua}");
        }
        assert_eq!(describe_browser(None), "unknown");
    }

    #[tokio::test]
    async fn limited_magic_link_is_success_without_looking_up_or_creating_a_user() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let mut settings = create_test_realm_setting(realm.id, false);
        settings.magic_link_enabled = true;
        let limits = Arc::new(EmailSendLimits::default());
        limits.reserve(realm.id.into(), "user@example.com").unwrap();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let realm = realm.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let settings = settings.clone();
                Box::pin(async move { Ok(Some(settings)) })
            });
        Arc::get_mut(&mut builder.security_event_repo)
            .unwrap()
            .expect_store_event()
            .times(1)
            .withf(|event| {
                event.details.as_ref().is_some_and(|details| {
                    details["reason"] == "email_rate_limited" && !details.to_string().contains("@")
                })
            })
            .returning(|_| Box::pin(async { Ok(()) }));
        let service = builder.build().with_email_limits(limits);
        assert!(
            service
                .generate_magic_link(magic_link_input(Uuid::new_v4()))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn no_magic_link_is_created_when_the_remember_me_choice_cannot_be_recorded() {
        let session_code = Uuid::new_v4();
        let mut builder = magic_link_send_builder();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_set_remember_me()
            .withf(move |code, remember| *code == session_code && !*remember)
            .times(1)
            .returning(|_, _| Box::pin(async { Err(AuthenticationError::Invalid) }));
        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_create_magic_link()
            .never();

        let result = builder
            .build()
            .generate_magic_link(magic_link_input(session_code))
            .await;

        assert!(
            result.is_err(),
            "a link that could carry a stale remember-me choice must not be sent"
        );
    }

    #[tokio::test]
    async fn a_vanished_auth_session_does_not_block_the_magic_link() {
        let session_code = Uuid::new_v4();
        let mut builder = magic_link_send_builder();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_set_remember_me()
            .withf(move |code, remember| *code == session_code && !*remember)
            .times(1)
            .returning(|_, _| Box::pin(async { Err(AuthenticationError::NotFound) }));
        // Stop right after the link is stored: the email path is not under test.
        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_create_magic_link()
            .times(1)
            .returning(|_, _, _, _, _, _, _, _| {
                Box::pin(async { Err(CoreError::InternalServerError) })
            });

        let _ = builder
            .build()
            .generate_magic_link(magic_link_input(session_code))
            .await;
    }

    // ── request_password_reset ──────────────────────────────────────────

    #[tokio::test]
    async fn request_password_reset_valid_email_returns_ok() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let settings = create_test_realm_setting(realm.id, true);
        let user = create_test_user_with_email(&realm, "user@example.com");

        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let settings_clone = settings.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings_clone.clone();
                Box::pin(async move { Ok(Some(s)) })
            });

        let user_clone = user.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_email()
            .returning(move |_, _| {
                let u = user_clone.clone();
                Box::pin(async move { Ok(Some(u)) })
            });

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_count_active_by_user_id()
            .returning(|_| Box::pin(async { Ok(0) }));

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_cleanup_expired()
            .returning(|| Box::pin(async { Ok(0) }));

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_magic_token()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "hashed".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2".to_string(),
                    ))
                })
            });

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_create()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.smtp_config_repo)
            .unwrap()
            .expect_get_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.security_event_repo)
            .unwrap()
            .expect_store_event()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .request_password_reset(RequestPasswordResetInput {
                realm_name: "test-realm".to_string(),
                email: "user@example.com".to_string(),
                base_url: "http://localhost:5555".to_string(),
                session_code: None,
                user_agent: Some("Mozilla/5.0 (test)".to_string()),
            })
            .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn request_password_reset_unknown_email_returns_ok() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let settings = create_test_realm_setting(realm.id, true);

        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let settings_clone = settings.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings_clone.clone();
                Box::pin(async move { Ok(Some(s)) })
            });

        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_email()
            .returning(|_, _| Box::pin(async { Ok(None) }));

        let service = builder.build();
        let result = service
            .request_password_reset(RequestPasswordResetInput {
                realm_name: "test-realm".to_string(),
                email: "unknown@example.com".to_string(),
                base_url: "http://localhost:5555".to_string(),
                session_code: None,
                user_agent: Some("Mozilla/5.0 (test)".to_string()),
            })
            .await;

        // Must return Ok to avoid leaking email existence
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn request_password_reset_rate_limit_skips_token_creation() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let settings = create_test_realm_setting(realm.id, true);
        let user = create_test_user_with_email(&realm, "user@example.com");

        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let settings_clone = settings.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings_clone.clone();
                Box::pin(async move { Ok(Some(s)) })
            });

        let user_clone = user.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_email()
            .returning(move |_, _| {
                let u = user_clone.clone();
                Box::pin(async move { Ok(Some(u)) })
            });

        // Already 3 active tokens → rate limited
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_count_active_by_user_id()
            .returning(|_| Box::pin(async { Ok(3) }));

        // create() should NOT be called
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_create()
            .never()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .request_password_reset(RequestPasswordResetInput {
                realm_name: "test-realm".to_string(),
                email: "user@example.com".to_string(),
                base_url: "http://localhost:5555".to_string(),
                session_code: None,
                user_agent: Some("Mozilla/5.0 (test)".to_string()),
            })
            .await;

        // Returns Ok even when rate limited (no information leak)
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn request_password_reset_disabled_returns_forbidden() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let settings = create_test_realm_setting(realm.id, false);

        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let settings_clone = settings.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings_clone.clone();
                Box::pin(async move { Ok(Some(s)) })
            });

        let service = builder.build();
        let result = service
            .request_password_reset(RequestPasswordResetInput {
                realm_name: "test-realm".to_string(),
                email: "user@example.com".to_string(),
                base_url: "http://localhost:5555".to_string(),
                session_code: None,
                user_agent: Some("Mozilla/5.0 (test)".to_string()),
            })
            .await;

        assert!(matches!(result, Err(CoreError::Forbidden(_))));
    }

    #[tokio::test]
    async fn update_password_refuses_a_login_that_owes_no_password_update() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .never();

        let result = builder
            .build()
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "a step token that owes no password update must not change the password: {result:?}"
        );
    }

    fn builder_owing_a_password_update(realm: &Realm, user: &User) -> TridentTestBuilder {
        let mut builder = TridentTestBuilder::new().with_realm_and_user(realm, user);
        let user_id = user.id;
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let mut temporary = password_credential(user_id);
                temporary.temporary = true;
                Box::pin(async move { Ok(vec![temporary]) })
            });
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "$argon2id$v=19$m=7168,t=5,p=1$new".to_string(),
                        "salt".to_string(),
                        5,
                        "argon2id".to_string(),
                    ))
                })
            });
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_password_credential()
            .never();
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .never();
        builder
    }

    #[tokio::test]
    async fn update_password_replaces_the_credential_in_one_write_and_clears_the_action() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder =
            builder_owing_a_password_update(&realm, &user).with_user_access_revoked(1);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .times(1)
            .withf(|_, hash, temporary| hash.hash.ends_with("$new") && !temporary)
            .returning(|_, _, _| Box::pin(async { Ok(()) }));
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .times(1)
            .returning(|_, _| Box::pin(async { Err(RequiredActionError::NotFound) }));

        let result = builder
            .build()
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(
            result.is_ok(),
            "a password update owed by a temporary credential, with no persisted action row, succeeds: {result:?}"
        );
    }

    #[tokio::test]
    async fn update_password_does_not_end_a_login_whose_otp_was_not_answered() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::UpdatePassword];
        let user_id = user.id;
        let mut builder = TridentTestBuilder::new()
            .with_realm_and_user(&realm, &user)
            .with_user_access_revoked(1);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let credentials = vec![password_credential(user_id), otp_credential(user_id)];
                Box::pin(async move { Ok(credentials) })
            });
        expect_mfa_policy_lookups(&mut builder);
        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "$argon2id$v=19$m=7168,t=5,p=1$new".to_string(),
                        "salt".to_string(),
                        5,
                        "argon2id".to_string(),
                    ))
                })
            });
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .returning(|_, _, _| Box::pin(async { Ok(()) }));
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));
        expect_no_authorization_code(&mut builder);

        let result = builder
            .build()
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: false,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "an OTP user must answer the OTP before the login ends: {result:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_credential_write_reports_the_error_and_touches_nothing_else() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder =
            builder_owing_a_password_update(&realm, &user).with_user_access_revoked(0);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .times(1)
            .returning(|_, _, _| Box::pin(async { Err(CredentialError::CreateCredentialError) }));
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .never();

        let result = builder
            .build()
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::CreateCredentialError)),
            "the repository failure must surface, not be swallowed: {result:?}"
        );
    }

    #[tokio::test]
    async fn verify_otp_refuses_an_enrolment_nobody_asked_for() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::VerifyEmail]) }));
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .never();

        let result = builder
            .build()
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "an OTP enrolment nobody asked for must be refused: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn update_password_revokes_all_user_tokens() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![
            RequiredAction::UpdatePassword,
            RequiredAction::ConfigurePasskey,
        ];
        let user_id = user.id;

        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_password_credential()
            .returning(|_| Box::pin(async { Err(CredentialError::GetPasswordCredentialError) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .returning(|_, _, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "new_hash".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2".to_string(),
                    ))
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .returning(move |_, _, _, _, _| {
                let cred = Credential {
                    id: Uuid::new_v4(),
                    salt: Some("salt".to_string()),
                    credential_type: CredentialType::Password,
                    user_id,
                    user_label: None,
                    secret_data: "new_hash".to_string(),
                    credential_data: CredentialData::new_hash(1, "argon2".to_string()),
                    temporary: false,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    webauthn_credential_id: None,
                };
                Box::pin(async move { Ok(cred) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = builder.with_user_access_revoked(1).build();

        let result = service
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(result.is_ok(), "update_password should succeed: {result:?}");
    }

    #[tokio::test]
    async fn update_password_succeeds_for_a_temporary_password_without_a_stored_required_action() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let user_id = user.id;

        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let temporary = Credential {
                    id: Uuid::new_v4(),
                    salt: Some("salt".to_string()),
                    credential_type: CredentialType::Password,
                    user_id,
                    user_label: None,
                    secret_data: "temporary_hash".to_string(),
                    credential_data: CredentialData::new_hash(1, "argon2".to_string()),
                    temporary: true,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    webauthn_credential_id: None,
                };
                Box::pin(async move { Ok(vec![temporary]) })
            });
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_password_credential()
            .returning(|_| Box::pin(async { Err(CredentialError::GetPasswordCredentialError) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .returning(|_, _, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "new_hash".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2".to_string(),
                    ))
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .returning(move |_, _, _, _, _| {
                let cred = Credential {
                    id: Uuid::new_v4(),
                    salt: Some("salt".to_string()),
                    credential_type: CredentialType::Password,
                    user_id,
                    user_label: None,
                    secret_data: "new_hash".to_string(),
                    credential_data: CredentialData::new_hash(1, "argon2".to_string()),
                    temporary: false,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    webauthn_credential_id: None,
                };
                Box::pin(async move { Ok(cred) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Err(RequiredActionError::NotFound) }));

        let service = builder.with_user_access_revoked(1).build();

        let result = service
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "test-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(result.is_ok(), "update_password should succeed: {result:?}");
    }

    #[tokio::test]
    async fn update_password_refuses_a_realm_name_the_subject_does_not_belong_to() {
        let realm = create_test_realm_with_name("test-realm");
        let neighbour = create_test_realm_with_name("neighbour-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let mut builder = TridentTestBuilder::new();

        let resolved = neighbour.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .withf(|name| name == "neighbour-realm")
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let owner = user.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let user = owner.clone();
                Box::pin(async move { Ok(Unscoped::new(user)) })
            });

        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .never()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .never()
            .returning(|_, _, _, _, _| {
                Box::pin(async { Err(CredentialError::CreateCredentialError) })
            });

        let service = builder.with_user_access_revoked(0).build();

        let result = service
            .update_password(
                Identity::User(user),
                UpdatePasswordInput {
                    realm_name: "neighbour-realm".to_string(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    value: "Str0ng!P@ssword#2024".to_string(),
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::NotFound)),
            "the realm name on the input must be read and refused when the subject belongs to              another realm, and the matching realm name is accepted by              update_password_revokes_all_user_tokens: {result:?}"
        );
    }

    #[tokio::test]
    async fn complete_password_reset_valid_token_succeeds() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let token_id = Uuid::new_v4();

        let prt = PasswordResetToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            realm_id: realm.id.into(),
            token_id,
            token_hash: "hashed_token".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            auth_session_code: None,
        };
        let prt_user_id = prt.user_id;

        let resolved = realm.clone();
        let settings_realm_id = realm.id;
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                Box::pin(async move { Ok(Some(RealmSetting::new(settings_realm_id, None))) })
            });

        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let r = resolved.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let prt_clone = prt.clone();
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(move |_| {
                let t = prt_clone.clone();
                Box::pin(async move { Ok(Some(t)) })
            });

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_verify_magic_token()
            .returning(|_, _| Box::pin(async { Ok(true) }));

        // Policy lookup: no stored policy → use CNIL defaults
        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        // User lookup for username/email context
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| Box::pin(async { Err(CoreError::NotFound) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_password_credential()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .returning(|_, _, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "new_hash".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2".to_string(),
                    ))
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_credential()
            .returning(move |_, _, _, _, _| {
                let cred = crate::domain::credential::entities::Credential {
                    id: Uuid::new_v4(),
                    salt: Some("salt".to_string()),
                    credential_type: CredentialType::Password,
                    user_id: prt_user_id,
                    user_label: None,
                    secret_data: "new_hash".to_string(),
                    credential_data: CredentialData::new_hash(1, "argon2".to_string()),
                    temporary: false,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    webauthn_credential_id: None,
                };
                Box::pin(async move { Ok(cred) })
            });

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_delete_all_by_user_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.security_event_repo)
            .unwrap()
            .expect_store_event()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.webhook_repo)
            .unwrap()
            .expect_notify()
            .returning(|_, _: WebhookPayload<()>| Box::pin(async { Ok(()) }));

        let service = builder.with_user_access_revoked(1).build();
        // Strong password satisfying CNIL defaults (≥12 chars, all classes, ≥80 bits entropy)
        let result = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session: None,
                token_id,
                token: "raw_token".to_string(),
                new_password: "Str0ng!P@ssword#2024".to_string(),
            })
            .await;

        assert!(result.is_ok(), "expected Ok, got Err");
    }

    #[tokio::test]
    async fn complete_password_reset_expired_token_returns_error() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let token_id = Uuid::new_v4();

        let prt = PasswordResetToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            realm_id: realm.id.into(),
            token_id,
            token_hash: "hashed_token".to_string(),
            created_at: Utc::now() - Duration::hours(1),
            expires_at: Utc::now() - Duration::minutes(30), // expired
            auth_session_code: None,
        };

        let prt_clone = prt.clone();
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(move |_| {
                let t = prt_clone.clone();
                Box::pin(async move { Ok(Some(t)) })
            });

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_delete_by_token_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session: None,
                token_id,
                token: "raw_token".to_string(),
                new_password: "newpassword123".to_string(),
            })
            .await;

        assert!(matches!(result, Err(CoreError::ExpiredToken)));
    }

    #[tokio::test]
    async fn complete_password_reset_invalid_token_returns_error() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let token_id = Uuid::new_v4();

        let prt = PasswordResetToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            realm_id: realm.id.into(),
            token_id,
            token_hash: "hashed_token".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            auth_session_code: None,
        };

        let prt_clone = prt.clone();
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(move |_| {
                let t = prt_clone.clone();
                Box::pin(async move { Ok(Some(t)) })
            });

        // Token verification fails
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_verify_magic_token()
            .returning(|_, _| Box::pin(async { Ok(false) }));

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_delete_by_token_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session: None,
                token_id,
                token: "wrong_token".to_string(),
                new_password: "newpassword123".to_string(),
            })
            .await;

        assert!(matches!(result, Err(CoreError::InvalidToken)));
    }

    #[tokio::test]
    async fn complete_password_reset_not_found_token_returns_error() {
        let mut builder = TridentTestBuilder::new();
        let token_id = Uuid::new_v4();

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        let service = builder.build();
        let result = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session: None,
                token_id,
                token: "raw_token".to_string(),
                new_password: "newpassword123".to_string(),
            })
            .await;

        assert!(matches!(result, Err(CoreError::NotFound)));
    }

    // ── OTP enrolment (FK-003) ──────────────────────────────────────────

    /// 20 raw bytes encoded as base32/RFC4648 without padding — the only shape
    /// `TotpSecret::to_bytes` accepts.
    const TEST_SESSION_CODE: &str = "0192a6f0-0000-7000-8000-000000000001";

    const SERVER_SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    /// A second, different well-formed secret, standing in for one an attacker
    /// picked themselves instead of using the one the server issued.
    const ATTACKER_SECRET: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn current_code_for(secret_b32: &str) -> String {
        let bytes = TotpSecret::from_base32(secret_b32)
            .to_bytes()
            .expect("test secret must decode to 20 bytes");

        let counter = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before UNIX_EPOCH")
            .as_secs()
            / 30;

        let code = generate_totp_code(&bytes, counter, 6).expect("code generation must succeed");
        format!("{code:06}")
    }

    fn enrollment_for(user_id: Uuid, secret: &str, expires_at: DateTime<Utc>) -> OtpEnrollment {
        OtpEnrollment {
            id: Uuid::new_v4(),
            user_id,
            secret: secret.to_string(),
            expires_at,
            created_at: Utc::now(),
        }
    }

    fn otp_credential(user_id: Uuid) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            salt: None,
            credential_type: CredentialType::Otp,
            user_id,
            user_label: Some("victim phone".to_string()),
            secret_data: SERVER_SECRET.to_string(),
            credential_data: CredentialData::new_hash(1, "argon2".to_string()),
            temporary: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            webauthn_credential_id: None,
        }
    }

    fn created_otp_credential(user_id: Uuid, secret_data: String) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            salt: None,
            credential_type: CredentialType::Otp,
            user_id,
            user_label: None,
            secret_data,
            credential_data: CredentialData::new_hash(1, "argon2".to_string()),
            temporary: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            webauthn_credential_id: None,
        }
    }

    #[tokio::test]
    async fn setup_otp_persists_candidate_secret_server_side() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let recorded: CapturedEnrollment = Arc::new(Mutex::new(None));
        let sink = Arc::clone(&recorded);

        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_start_enrollment()
            .times(1)
            .returning(move |user_id, secret, expires_at| {
                *sink.lock().expect("mutex poisoned") = Some((user_id, secret.clone(), expires_at));
                Box::pin(async move {
                    Ok(OtpEnrollment {
                        id: Uuid::new_v4(),
                        user_id,
                        secret,
                        expires_at,
                        created_at: Utc::now(),
                    })
                })
            });

        let service = builder.build();
        let before = Utc::now();
        let result = service
            .setup_otp(
                Identity::User(user.clone()),
                SetupOtpInput {
                    issuer: "https://idp.example".to_string(),
                },
            )
            .await
            .expect("setup_otp must succeed");

        let (persisted_user, persisted_secret, expires_at) = recorded
            .lock()
            .expect("mutex poisoned")
            .clone()
            .expect("setup_otp must persist the candidate secret server-side");

        assert_eq!(persisted_user, user.id);
        assert_eq!(
            persisted_secret, result.secret,
            "the persisted candidate must be the very secret handed to the user"
        );
        assert!(
            expires_at > before + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES - 1)
                && expires_at < before + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES + 1),
            "enrolment must expire after the configured TTL, got {expires_at}"
        );
    }

    #[tokio::test]
    async fn verify_otp_rejects_code_computed_from_caller_chosen_secret() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        // The server did issue an enrolment — for a secret the caller does not use.
        let user_id = user.id;
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(move |_, _| {
                let enrollment = enrollment_for(
                    user_id,
                    SERVER_SECRET,
                    Utc::now() + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES),
                );
                Box::pin(async move { Ok(Some(enrollment)) })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .never()
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        let service = builder.build();
        let result = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(ATTACKER_SECRET),
                    label: Some("attacker device".to_string()),
                },
            )
            .await;

        assert!(
            result.is_err(),
            "a code valid only against a caller-chosen secret must not enrol anything"
        );
    }

    #[tokio::test]
    async fn verify_otp_without_pending_enrollment_is_rejected() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(|_, _| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .never()
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        let service = builder.build();
        let result = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await;

        assert!(
            result.is_err(),
            "verify_otp must refuse when setup_otp never ran"
        );
    }

    #[tokio::test]
    async fn a_wrong_otp_code_is_refused_even_when_the_lockout_counter_cannot_be_written() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session_code = Uuid::new_v4();
        let mut builder = TridentTestBuilder::new();

        let resolved = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Err(CoreError::InternalServerError) }));

        let session = auth_session_without_state(&realm, session_code);
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = session.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });

        let credential = otp_credential(user.id);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let credential = credential.clone();
                Box::pin(async move { Ok(vec![credential]) })
            });

        let stored = user.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let stored = stored.clone();
                Box::pin(async move { Ok(Unscoped::new(stored)) })
            });
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_increment_failed_login_attempts()
            .returning(|_, _, _| Box::pin(async { Err(CoreError::InternalServerError) }));

        let service = builder.build();
        let result = service
            .challenge_otp(
                Identity::User(user),
                ChallengeOtpInput {
                    webapp_base_url: TEST_WEBAPP_URL.to_string(),
                    session_code: session_code.to_string(),
                    code: "000000".to_string(),
                },
            )
            .await;

        assert!(
            matches!(result.err(), Some(CoreError::TotpVerificationFailed(_))),
            "a wrong code must be reported as such, not as a storage failure"
        );
    }

    #[tokio::test]
    async fn the_right_otp_code_is_refused_once_the_store_holds_a_lock_the_caller_has_not_seen() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session_code = Uuid::new_v4();
        let mut builder = TridentTestBuilder::new();

        let resolved = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let session = auth_session_without_state(&realm, session_code);
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = session.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });

        let credential = otp_credential(user.id);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let credential = credential.clone();
                Box::pin(async move { Ok(vec![credential]) })
            });

        let mut locked = user.clone();
        locked.locked_until = Some(Utc::now() + Duration::minutes(15));
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_id()
            .times(1)
            .returning(move |_| {
                let locked = locked.clone();
                Box::pin(async move { Ok(Unscoped::new(locked)) })
            });
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_increment_failed_login_attempts()
            .never();

        assert!(
            !user.is_locked(Utc::now()),
            "the caller's copy of the user predates the lock"
        );

        let result = builder
            .build()
            .challenge_otp(
                Identity::User(user),
                ChallengeOtpInput {
                    webapp_base_url: TEST_WEBAPP_URL.to_string(),
                    session_code: session_code.to_string(),
                    code: current_code_for(SERVER_SECRET),
                },
            )
            .await;

        assert!(
            matches!(result.err(), Some(CoreError::AccountLocked)),
            "the lock in the store decides, not the copy the caller carries"
        );
    }

    #[tokio::test]
    async fn verify_otp_rejects_expired_enrollment() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        // Stands in for the adapter: only hands back the enrolment while the
        // `now` the service passes is still before `expires_at`.
        let user_id = user.id;
        let expires_at = Utc::now() - Duration::minutes(1);
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(move |_, now| {
                let enrollment = enrollment_for(user_id, SERVER_SECRET, expires_at);
                Box::pin(async move {
                    Ok(if enrollment.expires_at > now {
                        Some(enrollment)
                    } else {
                        None
                    })
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .never()
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        let service = builder.build();
        let result = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await;

        assert!(
            result.is_err(),
            "an enrolment past its TTL must not be usable"
        );
    }

    #[tokio::test]
    async fn verify_otp_rejects_second_use_of_same_enrollment() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::ConfigurePasskey];
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);
        expect_mfa_policy_lookups(&mut builder);

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        // Stands in for the adapter's compare-and-swap: claimable exactly once.
        let user_id = user.id;
        let claimed = Arc::new(Mutex::new(false));
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(move |_, _| {
                let already_claimed = {
                    let mut guard = claimed.lock().expect("mutex poisoned");
                    let seen = *guard;
                    *guard = true;
                    seen
                };
                let enrollment = enrollment_for(
                    user_id,
                    SERVER_SECRET,
                    Utc::now() + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES),
                );
                Box::pin(async move {
                    Ok(if already_claimed {
                        None
                    } else {
                        Some(enrollment)
                    })
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .times(1)
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let first = service
            .verify_otp(
                Identity::User(user.clone()),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await;
        assert!(first.is_ok(), "the first enrolment must succeed");

        let second = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await;

        assert!(
            second.is_err(),
            "an enrolment already claimed must not be replayable"
        );
    }

    #[tokio::test]
    async fn verify_otp_rejects_reenrollment_without_configure_otp_and_keeps_existing_credential() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "victim@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);

        let victim_credential = otp_credential(user.id);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let cred = victim_credential.clone();
                Box::pin(async move { Ok(vec![cred]) })
            });

        // The victim was never asked to (re)configure OTP.
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        // The victim's second factor must survive untouched…
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_by_id()
            .never()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        // …and nothing of the attacker's must be written.
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .never()
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        // The rejection must happen before any pending enrolment is burnt.
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .never()
            .returning(|_, _| Box::pin(async { Ok(None) }));

        let service = builder.build();
        let result = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: Some("attacker device".to_string()),
                },
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "re-enrolment without a ConfigureOtp required action must be forbidden"
        );
    }

    #[tokio::test]
    async fn verify_otp_allows_reenrollment_when_configure_otp_is_required() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::ConfigurePasskey];
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);
        expect_mfa_policy_lookups(&mut builder);

        let stale_credential = otp_credential(user.id);
        let stale_credential_id = stale_credential.id;
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let cred = stale_credential.clone();
                Box::pin(async move { Ok(vec![cred]) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));

        let user_id = user.id;
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(move |_, _| {
                let enrollment = enrollment_for(
                    user_id,
                    SERVER_SECRET,
                    Utc::now() + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES),
                );
                Box::pin(async move { Ok(Some(enrollment)) })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_by_id()
            .times(1)
            .withf(move |_, id| *id == stale_credential_id)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .times(1)
            .withf(|_, _, secret, _, _| secret == SERVER_SECRET)
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: "http://localhost:5555".to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: Some("new phone".to_string()),
                },
            )
            .await;

        let output = result.expect("a user carrying ConfigureOtp must be able to re-enrol");
        assert!(
            matches!(
                output.progress,
                LoginProgress::ActionsPending(ref actions)
                    if actions == &vec![RequiredAction::ConfigurePasskey]
            ),
            "the next required action must follow the OTP enrolment: {:?}",
            output.progress
        );
    }

    #[tokio::test]
    async fn verify_otp_completes_the_login_when_nothing_else_is_due() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &user);
        expect_mfa_policy_lookups(&mut builder);

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigureOtp]) }));
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let user_id = user.id;
        Arc::get_mut(&mut builder.otp_enrollment_repo)
            .unwrap()
            .expect_consume_enrollment()
            .returning(move |_, _| {
                let enrollment = enrollment_for(
                    user_id,
                    SERVER_SECRET,
                    Utc::now() + Duration::minutes(OTP_ENROLLMENT_TTL_MINUTES),
                );
                Box::pin(async move { Ok(Some(enrollment)) })
            });
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_custom_credential()
            .times(1)
            .returning(move |uid, _, secret, _, _| {
                let cred = created_otp_credential(uid, secret);
                Box::pin(async move { Ok(cred) })
            });

        let session_code = Uuid::parse_str(TEST_SESSION_CODE).expect("static fixture");
        let session = auth_session_with_challenge_issued_at(&realm, session_code, None);
        let session_clone = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = session_clone.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });
        expect_authorization_code(&mut builder, session);

        let output = builder
            .build()
            .verify_otp(
                Identity::User(user),
                VerifyOtpInput {
                    realm_name: realm.name.clone(),
                    session_code: TEST_SESSION_CODE.to_string(),
                    webapp_base_url: TEST_WEBAPP_URL.to_string(),
                    second_factor_verified: true,
                    code: current_code_for(SERVER_SECRET),
                    label: None,
                },
            )
            .await
            .expect("the enrolment must succeed");

        match output.progress {
            LoginProgress::Completed { login_url, .. } => assert!(
                login_url.contains("code="),
                "expected an authorization code in {login_url}"
            ),
            other => panic!("the login must end once nothing else is due: {other:?}"),
        }
    }

    fn expect_mfa_policy_lookups(builder: &mut TridentTestBuilder) {
        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(|_| Box::pin(async { Ok(None) }));
    }

    // ── Passkey enrolment (FK-003, WebAuthn side) ───────────────────────

    fn dummy_register_credential() -> RegisterPublicKeyCredential {
        serde_json::from_value(serde_json::json!({
            "id": "AAAA",
            "rawId": "AAAA",
            "response": {
                "attestationObject": "AAAA",
                "clientDataJSON": "AAAA",
            },
            "type": "public-key",
        }))
        .expect("static fixture must deserialize")
    }

    fn auth_session_with_challenge_issued_at(
        realm: &crate::domain::realm::entities::Realm,
        session_code: Uuid,
        issued_at: Option<DateTime<Utc>>,
    ) -> AuthSession {
        AuthSession {
            auth_evidence: None,
            auth_requirements: None,
            id: session_code,
            realm_id: realm.id,
            client_id: Uuid::new_v4(),
            protocol: AuthProtocol::OpenIdConnect,
            redirect_uri: "https://app.example/callback".to_string(),
            response_type: Some("code".to_string()),
            scope: Some("openid".to_string()),
            state: Some("state".to_string()),
            nonce: None,
            user_id: None,
            code: None,
            authenticated: false,
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(10),
            webauthn_challenge: None,
            webauthn_challenge_issued_at: issued_at,
            compass_flow_id: None,
            code_challenge: None,
            code_challenge_method: None,
            user_session_id: None,
            remember_me: false,
            reauth_session_id: None,
            consent_token_hash: None,
            prompt_consent: false,
            issuer: None,
            resource: None,
            max_age: None,
            acr_values: None,
            acr_essential: false,
            verified_factors: Vec::new(),
            certificate_thumbprint: None,
        }
    }

    fn auth_session_without_state(
        realm: &crate::domain::realm::entities::Realm,
        session_code: Uuid,
    ) -> AuthSession {
        AuthSession {
            state: None,
            ..auth_session_with_challenge_issued_at(realm, session_code, None)
        }
    }

    fn webauthn_create_input(session_code: Uuid) -> WebAuthnValidatePublicKeyInput {
        WebAuthnValidatePublicKeyInput {
            rp_info: WebAuthnRpInfo {
                rp_id: "localhost".to_string(),
                allowed_origin: "http://localhost:5555".to_string(),
            },
            session_code: session_code.to_string(),
            webapp_base_url: "http://localhost:5555".to_string(),
            second_factor_verified: true,
            credential: dummy_register_credential(),
        }
    }

    #[tokio::test]
    async fn webauthn_public_key_create_rejects_when_configure_passkey_not_required() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "victim@example.com");
        let owning = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = owning.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let settings_realm_id = realm.id;
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                Box::pin(async move { Ok(Some(RealmSetting::new(settings_realm_id, None))) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .never()
            .returning(|_| Box::pin(async { Err(AuthenticationError::NotFound) }));

        let service = builder.build();
        let result = service
            .webauthn_public_key_create(Identity::User(user), webauthn_create_input(Uuid::new_v4()))
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "enrolling a passkey requires a pending ConfigurePasskey required action"
        );
    }

    #[tokio::test]
    async fn webauthn_public_key_create_rejects_stale_challenge() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session_code = Uuid::new_v4();

        let settings_realm_id = realm.id;
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                Box::pin(async move { Ok(Some(RealmSetting::new(settings_realm_id, None))) })
            });

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![RequiredAction::ConfigurePasskey]) }));

        let owning_realm = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = owning_realm.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let stale = auth_session_with_challenge_issued_at(
            &realm,
            session_code,
            Some(Utc::now() - Duration::minutes(WEBAUTHN_CHALLENGE_TTL_MINUTES + 5)),
        );
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = stale.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_webauthn_credential()
            .never()
            .returning(|_, _| Box::pin(async { Err(CredentialError::CreateCredentialError) }));

        let service = builder.build();
        let result = service
            .webauthn_public_key_create(Identity::User(user), webauthn_create_input(session_code))
            .await;

        assert!(
            matches!(result, Err(CoreError::WebAuthnChallengeFailed)),
            "a challenge older than its TTL must be refused"
        );
    }

    fn password_credential(user_id: Uuid) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            salt: Some("salt".to_string()),
            credential_type: CredentialType::Password,
            user_id,
            user_label: None,
            secret_data: "new_hash".to_string(),
            credential_data: CredentialData::new_hash(1, "argon2".to_string()),
            temporary: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            webauthn_credential_id: None,
        }
    }

    fn magic_link_for(user_id: Uuid, realm_id: Uuid, session_code: Uuid) -> MagicLink {
        MagicLink {
            id: Uuid::new_v4(),
            user_id: Some(user_id),
            realm_id,
            magic_token_id: Uuid::new_v4(),
            magic_token_hash: "hashed".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(10),
            auth_session_code: Some(session_code),
        }
    }

    fn expect_pending_step_lookups(
        builder: &mut TridentTestBuilder,
        user: crate::domain::user::entities::User,
        credentials: Vec<Credential>,
        settings: RealmSetting,
    ) {
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let u = user.clone();
                Box::pin(async move { Ok(Unscoped::new(u)) })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_credentials_by_user_id()
            .returning(move |_| {
                let c = credentials.clone();
                Box::pin(async move { Ok(c) })
            });

        Arc::get_mut(&mut builder.user_role_repo)
            .unwrap()
            .expect_get_user_roles()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                let s = settings.clone();
                Box::pin(async move { Ok(Some(s)) })
            });
    }

    fn expect_no_authorization_code(builder: &mut TridentTestBuilder) {
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_complete_login()
            .never()
            .returning(|_, _, _, _, _| Box::pin(async { Err(AuthenticationError::NotFound) }));
        Arc::get_mut(&mut builder.sso_session)
            .unwrap()
            .expect_open_for_login()
            .never();
    }

    const TEST_SSO_COOKIE: &str = "sso-cookie-secret";
    const TEST_WEBAPP_URL: &str = "https://app.example.com";

    /// A login that ends must mint a code, open an SSO session, and bind the
    /// auth session to that very session.
    fn expect_authorization_code(builder: &mut TridentTestBuilder, session: AuthSession) {
        let sso_session_id = Uuid::new_v4();
        let auth_session_id = session.id;
        let client_id = session.client_id;

        Arc::get_mut(&mut builder.sso_session)
            .unwrap()
            .expect_open_for_login()
            .withf(move |_, _, client, _, _, _, _| *client == client_id)
            .times(1)
            .returning(move |_, _, _, _, _, _, _| {
                Box::pin(async move {
                    Ok(OpenedSsoSession {
                        session_id: sso_session_id,
                        cookie: TEST_SSO_COOKIE.to_string(),
                        max_age_secs: Some(3600),
                    })
                })
            });
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_complete_login()
            .withf(move |auth, _, _, sso, evidence| {
                evidence.is_none() && *auth == auth_session_id && *sso == sso_session_id
            })
            .times(1)
            .returning(|_, _, _, _, _| Box::pin(async { Ok(()) }));
    }

    struct MagicLinkFixture {
        builder: TridentTestBuilder,
        token_id: Uuid,
        session: AuthSession,
    }

    fn magic_link_fixture(
        realm: &crate::domain::realm::entities::Realm,
        user: &crate::domain::user::entities::User,
    ) -> MagicLinkFixture {
        let mut fixture = magic_link_fixture_without_browser_record(realm, user);
        Arc::get_mut(&mut fixture.builder.magic_link_repo)
            .unwrap()
            .expect_remember_browser()
            .returning(|_, _, _, _| Box::pin(async { Ok(false) }));
        fixture
    }

    /// The fixture without an answer for recording the redeeming browser.
    fn magic_link_fixture_without_browser_record(
        realm: &crate::domain::realm::entities::Realm,
        user: &crate::domain::user::entities::User,
    ) -> MagicLinkFixture {
        let mut builder = TridentTestBuilder::new();
        let session_code = Uuid::new_v4();
        let session = auth_session_with_challenge_issued_at(realm, session_code, None);

        let magic_link = magic_link_for(user.id, Uuid::from(realm.id), session_code);
        let token_id = magic_link.magic_token_id;

        let resolved = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let r = resolved.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(move |_| {
                let ml = magic_link.clone();
                Box::pin(async move { Ok(Some(ml)) })
            });

        let session_clone = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = session_clone.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_verify_magic_token()
            .returning(|_, _| Box::pin(async { Ok(true) }));

        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_consume()
            .returning({
                let user_id = user.id;
                move |_| {
                    Box::pin(async move {
                        Ok(Some(crate::domain::trident::ports::ConsumedMagicLink {
                            user_id,
                            account_created: false,
                        }))
                    })
                }
            });
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        MagicLinkFixture {
            builder,
            token_id,
            session,
        }
    }

    fn test_smtp_config(realm_id: RealmId) -> ferriskey_domain::realm::SmtpConfig {
        ferriskey_domain::realm::SmtpConfig {
            id: Uuid::new_v4(),
            realm_id: realm_id.into(),
            host: "unused".into(),
            port: 25,
            username: String::new(),
            password: String::new(),
            from_email: "auth@example.com".into(),
            from_name: "Auth".into(),
            encryption: ferriskey_domain::realm::SmtpEncryption::None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Redeems a link from `browser_id` for an account whose passkey rule is
    /// `rule`, with the browser `known` or new to it.
    async fn redeem_from_browser(
        rule: Option<PasskeyRule>,
        known: bool,
        expect_email: bool,
    ) -> VerifyMagicLinkOutput {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture_without_browser_record(&realm, &user);
        let browser_session = Some(session.id);
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session);
        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_remember_browser()
            .times(1)
            .withf(|_, _, hash, label| {
                *hash == browser_recognition_hash("test-browser") && label == "Ladybird on macOS"
            })
            .returning(move |_, _, _, _| Box::pin(async move { Ok(known) }));
        // Strict for the passkey rule: a read when none is expected fails the test.
        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .returning(|_| Box::pin(async { Ok(LoginAdmission::Proceed) }));
        if let Some(rule) = rule {
            admission
                .expect_account_passkey_rule()
                .times(1)
                .returning(move |_, _, _| Box::pin(async move { Ok(rule) }));
        }
        let mut builder = builder.with_admission(admission);
        if expect_email {
            Arc::get_mut(&mut builder.smtp_config_repo)
                .unwrap()
                .expect_get_by_realm_id()
                .times(1)
                .returning(|realm_id| {
                    Box::pin(async move { Ok(Some(test_smtp_config(realm_id))) })
                });
            Arc::get_mut(&mut builder.email_port)
                .unwrap()
                .expect_send_email()
                .times(1)
                .withf(|_, email, subject, body, html| {
                    email == "user@example.com"
                        && subject == PASSKEY_RECOMMENDATION_SUBJECT
                        && body.contains("From: 198.51.100.7")
                        && body.contains("Browser: Ladybird on macOS")
                        && !body.contains("http")
                        && html.is_none()
                })
                .returning(|_, _, _, _, _| Box::pin(async { Ok(()) }));
            Arc::get_mut(&mut builder.security_event_repo)
                .unwrap()
                .expect_store_event()
                .times(1)
                .withf(|event| {
                    event
                        .details
                        .as_ref()
                        .and_then(|d| d.get("email_type"))
                        .and_then(|v| v.as_str())
                        == Some("passkey_recommendation")
                })
                .returning(|_| Box::pin(async { Ok(()) }));
        }
        builder
            .build()
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: Some(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Ladybird/1.0"
                        .to_string(),
                ),
                client_address: Some("198.51.100.7".to_string()),
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await
            .expect("the sign-in completes whatever the browser record says")
    }

    #[tokio::test]
    async fn a_new_browser_on_an_account_that_waives_its_passkey_is_sent_a_recommendation() {
        let output = redeem_from_browser(Some(PasskeyRule::Waived), false, true).await;
        assert!(output.login_url.contains("code="), "{}", output.login_url);
    }

    #[tokio::test]
    async fn a_known_browser_or_a_rule_that_is_not_waived_gets_no_recommendation() {
        // Known browser: the rule is not even read.
        redeem_from_browser(None, true, false).await;
        // New browser, but the account requires its passkey or holds none.
        redeem_from_browser(Some(PasskeyRule::Required), false, false).await;
        redeem_from_browser(Some(PasskeyRule::NotApplicable), false, false).await;
    }

    #[test]
    fn the_recommendation_names_the_time_address_and_browser_without_a_link() {
        use chrono::TimeZone as _;
        let at = Utc.with_ymd_and_hms(2026, 11, 24, 11, 43, 0).unwrap();
        let body = passkey_recommendation_body(
            at,
            Some("203.0.113.9"),
            Some("Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"),
        );
        assert!(body.contains("When: 24 November 2026, 11:43 UTC"), "{body}");
        assert!(body.contains("From: 203.0.113.9"), "{body}");
        assert!(body.contains("Browser: Firefox on Linux"), "{body}");
        assert!(!body.contains("http"), "{body}");
    }

    #[tokio::test]
    async fn verify_magic_link_withholds_the_code_while_otp_enrolment_is_pending() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::ConfigureOtp];

        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();
        let result = service
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: None,
                client_address: None,
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await;

        assert!(
            matches!(result, Ok(ref out) if out.login_url.is_empty() && out.pending_actions.contains(&RequiredAction::ConfigureOtp)),
            "a magic link must continue setup without issuing a code: {result:?}"
        );
    }

    #[tokio::test]
    async fn verify_magic_link_withholds_the_code_from_an_otp_credential_holder() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture(&realm, &user);
        let browser_session = Some(session.id);

        let credentials = vec![otp_credential(user.id)];
        expect_pending_step_lookups(
            &mut builder,
            user,
            credentials,
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();
        let result = service
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: None,
                client_address: None,
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await;

        assert!(
            matches!(result, Ok(ref out) if out.login_url.is_empty()),
            "an OTP credential still demands a challenge before any code is minted: {result:?}"
        );
    }

    #[tokio::test]
    async fn verify_magic_link_does_not_stall_on_a_pending_email_verification() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::VerifyEmail];

        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session);

        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_delete_by_token_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: None,
                client_address: None,
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await;

        let output = result.expect("clicking the link already proves mailbox control");
        assert!(
            output.login_url.contains("code="),
            "expected an authorization code in {}",
            output.login_url
        );
        assert_eq!(
            output
                .sso_session
                .expect("a completed login opens a session")
                .cookie,
            TEST_SSO_COOKIE,
            "the browser completing the login must get the SSO cookie"
        );
    }

    #[tokio::test]
    async fn verify_magic_link_still_logs_in_a_user_owing_nothing() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session);

        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_delete_by_token_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder.build();
        let result = service
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: None,
                client_address: None,
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await;

        let output = result.expect("a user owing no step must still be logged in");
        assert!(
            output.login_url.contains("code="),
            "expected an authorization code in {}",
            output.login_url
        );
    }

    struct PasswordResetFixture {
        builder: TridentTestBuilder,
        token_id: Uuid,
        session: AuthSession,
    }

    fn password_reset_fixture(
        realm: &crate::domain::realm::entities::Realm,
        user: &crate::domain::user::entities::User,
    ) -> PasswordResetFixture {
        let mut builder = TridentTestBuilder::new();
        let token_id = Uuid::new_v4();
        let session_code = Uuid::new_v4();
        let session = auth_session_with_challenge_issued_at(realm, session_code, None);
        let user_id = user.id;

        let prt = PasswordResetToken {
            id: Uuid::new_v4(),
            user_id,
            realm_id: Uuid::from(realm.id),
            token_id,
            token_hash: "hashed_token".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            auth_session_code: Some(session_code),
        };

        let resolved = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let r = resolved.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .returning(move |_| {
                let t = prt.clone();
                Box::pin(async move { Ok(Some(t)) })
            });

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_verify_magic_token()
            .returning(|_, _| Box::pin(async { Ok(true) }));

        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_password_credential()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .returning(|_| {
                Box::pin(async {
                    Ok(HashResult::new(
                        "new_hash".to_string(),
                        "salt".to_string(),
                        1,
                        "argon2".to_string(),
                    ))
                })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .times(1)
            .returning(|_, _, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_delete_all_by_user_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .returning(|_, _| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.security_event_repo)
            .unwrap()
            .expect_store_event()
            .returning(|_| Box::pin(async { Ok(()) }));

        Arc::get_mut(&mut builder.webhook_repo)
            .unwrap()
            .expect_notify()
            .returning(|_, _: WebhookPayload<()>| Box::pin(async { Ok(()) }));

        let session_clone = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = session_clone.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });

        PasswordResetFixture {
            builder,
            token_id,
            session,
        }
    }

    #[tokio::test]
    async fn complete_password_reset_withholds_auto_login_while_an_action_is_pending() {
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::ConfigureOtp];

        let PasswordResetFixture {
            mut builder,
            token_id,
            ..
        } = password_reset_fixture(&realm, &user);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.with_user_access_revoked(1).build();
        let output = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session: None,
                token_id,
                token: "raw_token".to_string(),
                new_password: "Str0ng!P@ssword#2024".to_string(),
            })
            .await
            .expect("the password change itself must still go through");

        assert!(
            output.login_url.is_none(),
            "a residual required action must not be skipped by the reset auto-login"
        );
    }

    #[tokio::test]
    async fn complete_password_reset_still_logs_in_a_user_owing_nothing() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let PasswordResetFixture {
            mut builder,
            token_id,
            session,
        } = password_reset_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session);

        let service = builder.with_user_access_revoked(1).build();
        let output = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                token_id,
                token: "raw_token".to_string(),
                new_password: "Str0ng!P@ssword#2024".to_string(),
            })
            .await
            .expect("password reset must succeed");

        let url = output
            .login_url
            .expect("a user owing no step keeps the auto-login");
        assert!(
            url.contains("code="),
            "expected an authorization code in {url}"
        );
    }

    #[tokio::test]
    async fn the_shared_gate_refuses_an_otp_holder_for_passkey_and_webauthn_callers() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None);

        let credentials = vec![otp_credential(user.id)];
        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            credentials,
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();
        let result = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "passkey and webauthn waive nothing, so an OTP credential must block: {result:?}"
        );
    }

    #[tokio::test]
    async fn only_the_magic_link_path_waives_the_email_verification_step() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.required_actions = vec![RequiredAction::VerifyEmail];
        let session = auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None);

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();
        let result = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "the VerifyEmail waiver belongs to the magic link path only: {result:?}"
        );
    }

    #[tokio::test]
    async fn no_code_is_minted_when_the_sso_session_cannot_be_opened() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_without_state(&realm, Uuid::new_v4());

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        Arc::get_mut(&mut builder.sso_session)
            .unwrap()
            .expect_open_for_login()
            .times(1)
            .returning(|_, _, _, _, _, _, _| {
                Box::pin(async { Err(CoreError::SessionCreateError) })
            });
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_complete_login()
            .never();

        let service = builder.build();
        let result = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::SessionCreateError)),
            "a login that cannot open its session must not hand out a code: {result:?}"
        );
    }

    #[tokio::test]
    async fn no_code_is_minted_for_a_disabled_user() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.enabled = false;
        let session = auth_session_without_state(&realm, Uuid::new_v4());

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let result = builder
            .build()
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::UserDisabled)),
            "a disabled user must not get a code: {result:?}"
        );
    }

    #[tokio::test]
    async fn no_code_is_minted_for_a_locked_user() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let mut user = create_test_user_with_email(&realm, "user@example.com");
        user.locked_until = Some(Utc::now() + Duration::hours(1));
        let session = auth_session_without_state(&realm, Uuid::new_v4());

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let result = builder
            .build()
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::AccountLocked)),
            "a locked user must not get a code: {result:?}"
        );
    }

    #[tokio::test]
    async fn an_authorization_code_is_issued_when_the_session_carries_no_state() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_without_state(&realm, Uuid::new_v4());

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session.clone());

        let service = builder.build();
        let (login_url, _) = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await
            .expect("an absent state must not block the authorization code")
            .into_parts();

        assert!(
            login_url.contains("code="),
            "expected an authorization code in {login_url}"
        );
        assert!(
            !login_url.contains("state="),
            "nothing was requested to be relayed back, so no state may be echoed: {login_url}"
        );
    }

    #[tokio::test]
    async fn the_mfa_path_hands_back_the_same_url_the_password_path_would() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = AuthSession {
            redirect_uri: "https://app.example/callback?tenant=acme".to_string(),
            state: Some("a b&next=https://evil.example".to_string()),
            ..auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None)
        };

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session.clone());

        let service = builder.build();
        let (login_url, _) = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await
            .expect("a user owing nothing must get an authorization code")
            .into_parts();

        assert!(
            login_url.starts_with("https://app.example/callback?tenant=acme&code="),
            "an existing query string must be extended, not clobbered: {login_url}"
        );
        assert!(
            login_url.ends_with("&state=a%20b%26next%3Dhttps%3A%2F%2Fevil.example"),
            "state must be echoed back percent-encoded: {login_url}"
        );
    }

    fn passkey_rp_info() -> WebAuthnRpInfo {
        WebAuthnRpInfo {
            rp_id: "localhost".to_string(),
            allowed_origin: "http://localhost:5555".to_string(),
        }
    }

    fn passkey_signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x42; 32]).expect("the fixed scalar is a valid p256 secret")
    }

    fn webauthn_credential_for(credential_id: &[u8], key: &SigningKey) -> WebAuthnCredential {
        let point = key.verifying_key().to_sec1_point(false);

        WebAuthnCredential {
            cred_id: credential_id.to_vec().into(),
            cred: COSEKey {
                type_: COSEAlgorithm::ES256,
                key: COSEKeyType::EC_EC2(COSEEC2Key {
                    curve: ECDSACurve::SECP256R1,
                    x: point
                        .x()
                        .expect("an uncompressed point carries x")
                        .to_vec()
                        .into(),
                    y: point
                        .y()
                        .expect("an uncompressed point carries y")
                        .to_vec()
                        .into(),
                }),
            },
            counter: 0,
            transports: None,
            user_verified: true,
            backup_eligible: false,
            backup_state: false,
            registration_policy: Default::default(),
            extensions: Default::default(),
            attestation: ParsedAttestation::default(),
            attestation_format: AttestationFormat::None,
        }
    }

    fn stored_passkey_credential(user_id: Uuid, credential: WebAuthnCredential) -> Credential {
        let credential_id = credential.cred_id.to_vec();

        Credential {
            id: Uuid::new_v4(),
            salt: None,
            credential_type: CredentialType::WebAuthnPublicKeyCredential,
            user_id,
            user_label: None,
            secret_data: String::new(),
            credential_data: CredentialData::WebAuthn {
                credential: Box::new(credential),
            },
            temporary: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            webauthn_credential_id: Some(credential_id.into()),
        }
    }

    fn signed_passkey_assertion(
        challenge: &[u8],
        credential_id: &[u8],
        key: &SigningKey,
        claimed_user_handle: Uuid,
    ) -> PublicKeyCredential {
        signed_passkey_assertion_on(
            &passkey_rp_info().allowed_origin,
            challenge,
            credential_id,
            key,
            claimed_user_handle,
        )
    }

    /// An assertion the browser made on `origin`, for this relying party.
    fn signed_passkey_assertion_on(
        origin: &str,
        challenge: &[u8],
        credential_id: &[u8],
        key: &SigningKey,
        claimed_user_handle: Uuid,
    ) -> PublicKeyCredential {
        let rp_info = passkey_rp_info();

        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": BASE64_URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();

        let mut authenticator_data = Sha256::digest(rp_info.rp_id.as_bytes()).to_vec();
        authenticator_data.push(0x05);
        authenticator_data.extend_from_slice(&0u32.to_be_bytes());

        let mut signed_payload = authenticator_data.clone();
        signed_payload.extend_from_slice(&Sha256::digest(client_data.as_bytes()));

        let signature: Signature = key.sign(&signed_payload);

        serde_json::from_value(serde_json::json!({
            "id": BASE64_URL_SAFE_NO_PAD.encode(credential_id),
            "rawId": BASE64_URL_SAFE_NO_PAD.encode(credential_id),
            "response": {
                "authenticatorData": BASE64_URL_SAFE_NO_PAD.encode(&authenticator_data),
                "clientDataJSON": BASE64_URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "signature": BASE64_URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": BASE64_URL_SAFE_NO_PAD.encode(claimed_user_handle.as_bytes()),
            },
            "type": "public-key",
        }))
        .expect("the assertion fixture must deserialize")
    }

    struct PasskeyAssertionFixture {
        builder: TridentTestBuilder,
        session_code: Uuid,
        session: AuthSession,
        credential_id: Vec<u8>,
        credential: WebAuthnCredential,
        assertion: PublicKeyCredential,
    }

    fn passkey_assertion_fixture(
        realm: &crate::domain::realm::entities::Realm,
        claimed_user_handle: Uuid,
    ) -> PasskeyAssertionFixture {
        passkey_assertion_fixture_with_account(realm, claimed_user_handle, None)
    }

    fn passkey_assertion_fixture_with_account(
        realm: &Realm,
        claimed_user_handle: Uuid,
        identified_user: Option<Uuid>,
    ) -> PasskeyAssertionFixture {
        let key = passkey_signing_key();
        let credential_id = b"passkey-credential-id".to_vec();
        let credential = webauthn_credential_for(&credential_id, &key);

        let webauthn =
            build_webauthn_client(passkey_rp_info()).expect("the fixture rp info is valid");
        let (request, state) = webauthn
            .start_passkey_authentication(&[Passkey::from(credential.clone())])
            .expect("a challenge must be issued for an enrolled passkey");

        let session_code = Uuid::new_v4();
        let session = AuthSession {
            auth_evidence: None,
            auth_requirements: None,
            webauthn_challenge: Some(match identified_user {
                Some(user_id) => WebAuthnChallenge::AuthenticationForUser {
                    user_id,
                    authentication: state,
                },
                None => WebAuthnChallenge::Authentication(state),
            }),
            ..auth_session_with_challenge_issued_at(realm, session_code, Some(Utc::now()))
        };

        let assertion = signed_passkey_assertion(
            request.public_key.challenge.as_slice(),
            &credential_id,
            &key,
            claimed_user_handle,
        );

        let mut builder = TridentTestBuilder::new();

        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });

        let session_clone = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = session_clone.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });

        let mut challenge = session.webauthn_challenge.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_take_webauthn_challenge()
            .returning(move |_| {
                let claimed = challenge.take();
                Box::pin(async move { Ok(claimed) })
            });

        PasskeyAssertionFixture {
            builder,
            session_code,
            session,
            credential_id,
            credential,
            assertion,
        }
    }

    #[tokio::test]
    async fn legacy_passkey_action_rejects_a_valid_signature_for_another_bearer_account() {
        for omit_handle in [false, true] {
            let realm = create_test_realm_with_name("legacy-passkey-owner");
            let victim = create_test_user_with_email(&realm, "victim@example.com");
            let PasskeyAssertionFixture {
                mut builder,
                session_code,
                credential_id,
                mut assertion,
                ..
            } = passkey_assertion_fixture(&realm, victim.id);
            if omit_handle {
                assertion.response.user_handle = None;
            }
            let victim_id = victim.id;
            let resolved = victim.clone();
            Arc::get_mut(&mut builder.user_repo)
                .unwrap()
                .expect_get_by_id()
                .withf(move |id| *id == victim_id)
                .returning(move |_| {
                    let user = resolved.clone();
                    Box::pin(async move { Ok(Unscoped::new(user)) })
                });
            Arc::get_mut(&mut builder.credential_repo)
                .unwrap()
                .expect_get_webauthn_credential_by_credential_id_and_user()
                .withf(move |id, user| id == credential_id.as_slice() && user.get().id == victim_id)
                .times(1)
                .returning(|_, _| Box::pin(async { Ok(None) }));
            expect_no_authorization_code(&mut builder);
            let recorded = builder.recorded_evidence.clone();
            let result = builder
                .build()
                .webauthn_public_key_authenticate(
                    Identity::User(victim),
                    WebAuthnPublicKeyAuthenticateInput {
                        realm_name: realm.name,
                        session_code: session_code.to_string(),
                        webapp_base_url: TEST_WEBAPP_URL.into(),
                        rp_info: passkey_rp_info(),
                        credential: assertion,
                    },
                )
                .await;
            assert!(matches!(result, Err(CoreError::WebAuthnUnknownCredential)));
            assert!(
                recorded.lock().unwrap().is_empty(),
                "another account must not gain passkey evidence"
            );
        }
    }

    #[tokio::test]
    async fn passkey_authenticate_refuses_a_user_handle_the_signing_passkey_does_not_belong_to() {
        let realm = create_test_realm_with_name("passkey-realm");
        let victim = create_test_user_with_email(&realm, "victim@example.com");

        let PasskeyAssertionFixture {
            mut builder,
            session_code,
            credential_id,
            assertion,
            ..
        } = passkey_assertion_fixture(&realm, victim.id);

        let victim_id = victim.id;
        let expected_credential_id = credential_id.clone();
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_credential_by_credential_id_and_user()
            .withf(move |credential_id, user| {
                credential_id == expected_credential_id.as_slice() && user.get().id == victim_id
            })
            .returning(|_, _| Box::pin(async { Ok(None) }));

        expect_pending_step_lookups(
            &mut builder,
            victim.clone(),
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();

        let result = service
            .passkey_authenticate(PasskeyAuthenticateInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                realm_name: realm.name.clone(),
                session_code: session_code.to_string(),
                rp_info: passkey_rp_info(),
                credential: assertion,
                remember_me: false,
            })
            .await;

        let error = match result {
            Ok(output) => panic!(
                "a user handle the signing passkey does not belong to must not yield a code, got {}",
                output.login_url
            ),
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::WebAuthnUnknownCredential),
            "the claimed user handle must be rejected as a failed challenge: {error:?}"
        );
    }

    #[tokio::test]
    async fn passkey_authenticate_refuses_an_authentication_session_of_another_realm() {
        let url_realm = create_test_realm_with_name("passkey-realm");
        let session_realm = create_test_realm_with_name("neighbour-passkey-realm");
        let owner = create_test_user_with_email(&url_realm, "owner@example.com");

        let PasskeyAssertionFixture {
            session_code,
            session,
            credential_id,
            credential,
            assertion,
            ..
        } = passkey_assertion_fixture(&session_realm, owner.id);

        let mut builder = TridentTestBuilder::new();

        let resolved = url_realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let foreign_session = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = foreign_session.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });

        let owner_id = owner.id;
        let expected_credential_id = credential_id.clone();
        let stored = stored_passkey_credential(owner_id, credential);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_credential_by_credential_id_and_user()
            .withf(move |credential_id, user| {
                credential_id == expected_credential_id.as_slice() && user.get().id == owner_id
            })
            .returning(move |_, _| {
                let c = stored.clone();
                Box::pin(async move { Ok(Some(c)) })
            });

        expect_pending_step_lookups(
            &mut builder,
            owner.clone(),
            Vec::new(),
            create_test_realm_setting(url_realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.build();

        let result = service
            .passkey_authenticate(PasskeyAuthenticateInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                realm_name: url_realm.name.clone(),
                session_code: session_code.to_string(),
                rp_info: passkey_rp_info(),
                credential: assertion,
                remember_me: false,
            })
            .await;

        let error = match result {
            Ok(output) => panic!(
                "a validly signed assertion must not complete an authentication session of \
                 another realm, got {}",
                output.login_url
            ),
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::SessionNotFound),
            "the session must be refused for belonging to another realm, and the same assertion \
             on a session of the url realm is accepted by \
             passkey_authenticate_issues_the_code_for_the_owner_of_the_signing_passkey: {error:?}"
        );
    }

    async fn passkey_login_of(
        realm: &Realm,
        owner: crate::domain::user::entities::User,
        credentials: Vec<Credential>,
        code_expected: bool,
    ) -> Result<PasskeyAuthenticateOutput, CoreError> {
        passkey_login_with_handle(realm, owner, credentials, code_expected, None).await
    }

    async fn passkey_login_with_handle(
        realm: &Realm,
        owner: User,
        credentials: Vec<Credential>,
        code_expected: bool,
        identified_handle: Option<Option<Uuid>>,
    ) -> Result<PasskeyAuthenticateOutput, CoreError> {
        let PasskeyAssertionFixture {
            mut builder,
            session_code,
            session,
            credential_id,
            credential,
            mut assertion,
        } = passkey_assertion_fixture_with_account(
            realm,
            owner.id,
            identified_handle.map(|_| owner.id),
        );

        if let Some(handle) = identified_handle {
            assertion.response.user_handle = handle.map(|id| id.as_bytes().to_vec().into());
        }

        let owner_id = owner.id;
        let expected_credential_id = credential_id.clone();
        let stored = stored_passkey_credential(owner_id, credential);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_credential_by_credential_id_and_user()
            .withf(move |credential_id, user| {
                credential_id == expected_credential_id.as_slice() && user.get().id == owner_id
            })
            .returning(move |_, _| {
                let c = stored.clone();
                Box::pin(async move { Ok(Some(c)) })
            });

        expect_pending_step_lookups(
            &mut builder,
            owner,
            credentials,
            create_test_realm_setting(realm.id, false),
        );
        if code_expected {
            expect_authorization_code(&mut builder, session.clone());
        } else {
            expect_no_authorization_code(&mut builder);
        }

        let recorded = builder.recorded_evidence.clone();
        let service = builder.build();
        let input = || PasskeyAuthenticateInput {
            webapp_base_url: TEST_WEBAPP_URL.to_string(),
            realm_name: realm.name.clone(),
            session_code: session_code.to_string(),
            rp_info: passkey_rp_info(),
            credential: assertion.clone(),
            remember_me: false,
        };
        let result = service.passkey_authenticate(input()).await;
        if result.is_ok() {
            let proofs = recorded.lock().unwrap();
            assert_eq!(proofs.len(), 1);
            let expected_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&credential_id));
            assert!(
                matches!(&proofs[0].method, AuthenticationProof::Passkey { credential, uv: true, .. } if credential == &expected_hash)
            );
        }
        if code_expected {
            assert!(
                matches!(
                    service.passkey_authenticate(input()).await,
                    Err(CoreError::WebAuthnMissingChallenge)
                ),
                "a successfully signed assertion cannot be replayed"
            );
        }
        result
    }

    const RELATED_ORIGIN: &str = "https://desktop.example";

    /// A discoverable passkey login whose challenge was issued for
    /// `challenge_origin` (`None`: this server's own) and whose assertion the
    /// browser made on `assertion_origin`.
    async fn discoverable_passkey_login(
        challenge_origin: Option<&str>,
        assertion_origin: &str,
        code_expected: bool,
    ) -> Result<PasskeyAuthenticateOutput, CoreError> {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");
        let key = passkey_signing_key();
        let credential_id = b"passkey-credential-id".to_vec();
        let credential = webauthn_credential_for(&credential_id, &key);

        let (request, da) = build_webauthn_client(passkey_rp_info())
            .expect("the fixture rp info is valid")
            .start_discoverable_authentication()
            .expect("a discoverable challenge must be issued");
        let challenge = match challenge_origin {
            Some(origin) => WebAuthnChallenge::DiscoverableAuthenticationForOrigin {
                origin: origin.to_string(),
                authentication: da,
            },
            None => WebAuthnChallenge::DiscoverableAuthentication(da),
        };
        let session_code = Uuid::new_v4();
        let session = AuthSession {
            auth_evidence: None,
            auth_requirements: None,
            webauthn_challenge: Some(challenge),
            ..auth_session_with_challenge_issued_at(&realm, session_code, Some(Utc::now()))
        };
        let assertion = signed_passkey_assertion_on(
            assertion_origin,
            request.public_key.challenge.as_slice(),
            &credential_id,
            &key,
            owner.id,
        );

        let mut builder = TridentTestBuilder::new();
        let realm_clone = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let r = realm_clone.clone();
                Box::pin(async move { Ok(Some(r)) })
            });
        let session_clone = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let s = session_clone.clone();
                Box::pin(async move { Ok(Unscoped::new(s)) })
            });
        let mut stored_challenge = session.webauthn_challenge.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_take_webauthn_challenge()
            .returning(move |_| {
                let claimed = stored_challenge.take();
                Box::pin(async move { Ok(claimed) })
            });
        let owner_id = owner.id;
        let stored = stored_passkey_credential(owner_id, credential);
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_credential_by_credential_id_and_user()
            .returning(move |_, _| {
                let c = stored.clone();
                Box::pin(async move { Ok(Some(c)) })
            });
        expect_pending_step_lookups(
            &mut builder,
            owner,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        if code_expected {
            expect_authorization_code(&mut builder, session.clone());
        } else {
            expect_no_authorization_code(&mut builder);
        }

        builder
            .build()
            .passkey_authenticate(PasskeyAuthenticateInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                realm_name: realm.name.clone(),
                session_code: session_code.to_string(),
                rp_info: passkey_rp_info(),
                credential: assertion,
                remember_me: false,
            })
            .await
    }

    #[tokio::test]
    async fn a_challenge_issued_for_a_related_origin_accepts_an_assertion_made_there() {
        let output = discoverable_passkey_login(Some(RELATED_ORIGIN), RELATED_ORIGIN, true)
            .await
            .expect("the challenge names the origin the assertion was made on");

        assert!(output.completed);
        assert!(
            output
                .login_url
                .starts_with("https://app.example/callback?code="),
            "{}",
            output.login_url
        );
    }

    #[tokio::test]
    async fn an_ordinary_challenge_refuses_an_assertion_made_on_a_related_origin() {
        let result = discoverable_passkey_login(None, RELATED_ORIGIN, false).await;

        assert!(
            matches!(result, Err(CoreError::WebAuthnInvalidAssertion)),
            "only a challenge issued for the related origin may accept it: {:?}",
            result.as_ref().err()
        );
    }

    #[tokio::test]
    async fn a_related_origin_challenge_refuses_an_assertion_made_on_another_origin() {
        let result =
            discoverable_passkey_login(Some(RELATED_ORIGIN), "https://evil.example", false).await;

        assert!(
            matches!(result, Err(CoreError::WebAuthnInvalidAssertion)),
            "{:?}",
            result.as_ref().err()
        );
    }

    #[tokio::test]
    async fn an_ordinary_discoverable_challenge_still_accepts_this_servers_own_origin() {
        let output = discoverable_passkey_login(None, &passkey_rp_info().allowed_origin, true)
            .await
            .expect("ordinary passkey sign-in is unchanged");

        assert!(output.completed);
    }

    #[tokio::test]
    async fn passkey_authenticate_issues_the_code_for_the_owner_of_the_signing_passkey() {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");

        let output = passkey_login_of(&realm, owner, Vec::new(), true)
            .await
            .expect("the owner of the signing passkey must complete authentication");

        assert!(
            output
                .login_url
                .starts_with("https://app.example/callback?code="),
            "the owner must be redirected with an authorization code: {}",
            output.login_url
        );
    }

    #[tokio::test]
    async fn username_assisted_passkey_accepts_an_absent_or_matching_user_handle() {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");
        for handle in [None, Some(owner.id)] {
            let output =
                passkey_login_with_handle(&realm, owner.clone(), vec![], true, Some(handle))
                    .await
                    .expect("the account bound to the challenge owns this signing credential");
            assert!(output.login_url.contains("code="));
        }
    }

    #[test]
    fn passkey_assertions_accept_both_absent_and_null_user_handle() {
        let assertion = signed_passkey_assertion(
            b"challenge",
            b"credential-id",
            &passkey_signing_key(),
            Uuid::new_v4(),
        );
        let mut json = serde_json::to_value(assertion).unwrap();
        json["response"]
            .as_object_mut()
            .unwrap()
            .remove("userHandle");
        let absent: PublicKeyCredential = serde_json::from_value(json.clone()).unwrap();
        assert!(absent.get_user_unique_id().is_none());
        json["response"]["userHandle"] = serde_json::Value::Null;
        let null: PublicKeyCredential = serde_json::from_value(json).unwrap();
        assert!(null.get_user_unique_id().is_none());
    }

    #[tokio::test]
    async fn passkey_options_report_unknown_user_without_hiding_repository_failures() {
        let realm = create_test_realm_with_name("passkey-realm");
        let caller = create_test_user_with_email(&realm, "caller@example.com");
        for outcome in ["missing", "foreign", "no-credentials", "repository-error"] {
            let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &caller);
            let mut returned_user = caller.clone();
            if outcome == "foreign" {
                returned_user.realm_id = RealmId::from(Uuid::new_v4());
            }
            Arc::get_mut(&mut builder.user_repo)
                .unwrap()
                .expect_find_by_username()
                .returning(move |_, _| {
                    let user = returned_user.clone();
                    Box::pin(async move {
                        match outcome {
                            "repository-error" => Err(CoreError::InternalServerError),
                            "missing" => Ok(None),
                            _ => Ok(Some(user)),
                        }
                    })
                });
            if outcome == "no-credentials" {
                Arc::get_mut(&mut builder.credential_repo)
                    .unwrap()
                    .expect_get_webauthn_public_key_credentials()
                    .returning(|_| Box::pin(async { Ok(vec![]) }));
            }
            let session_code = Uuid::new_v4();
            expect_session_of(&mut builder, &realm, session_code);
            Arc::get_mut(&mut builder.auth_session_repo)
                .unwrap()
                .expect_save_webauthn_challenge()
                .never();
            let result = builder
                .build()
                .passkey_request_options(PasskeyRequestOptionsInput {
                    realm_name: realm.name.clone(),
                    session_code: session_code.to_string(),
                    username: Some(caller.username.clone()),
                    rp_info: passkey_rp_info(),
                    related_origin: None,
                })
                .await;
            match outcome {
                "repository-error" => {
                    assert!(matches!(result, Err(CoreError::InternalServerError)))
                }
                _ => assert!(
                    matches!(result, Err(CoreError::WebAuthnUnknownUser)),
                    "{outcome}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn passkey_credential_lookup_hides_foreign_accounts_but_not_repository_failures() {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");
        for outcome in [
            "missing",
            "foreign",
            "wrong-owner",
            "user-store-error",
            "credential-store-error",
        ] {
            let mut builder = TridentTestBuilder::new();
            let mut returned_user = owner.clone();
            if outcome == "foreign" {
                returned_user.realm_id = RealmId::from(Uuid::new_v4());
            }
            Arc::get_mut(&mut builder.user_repo)
                .unwrap()
                .expect_get_by_id()
                .returning(move |_| {
                    let user = returned_user.clone();
                    Box::pin(async move {
                        match outcome {
                            "missing" => Err(CoreError::NotFound),
                            "user-store-error" => Err(CoreError::InternalServerError),
                            _ => Ok(Unscoped::new(user)),
                        }
                    })
                });
            if matches!(outcome, "wrong-owner" | "credential-store-error") {
                Arc::get_mut(&mut builder.credential_repo)
                    .unwrap()
                    .expect_get_webauthn_credential_by_credential_id_and_user()
                    .returning(move |_, _| {
                        Box::pin(async move {
                            if outcome == "credential-store-error" {
                                Err(CredentialError::GetUserCredentialsError)
                            } else {
                                Ok(None)
                            }
                        })
                    });
            }
            let result = builder
                .build()
                .resolve_webauthn_credential(
                    b"credential-id",
                    owner.id.as_bytes(),
                    &RealmScope::from_realm(realm.clone()),
                )
                .await;
            match outcome {
                "user-store-error" | "credential-store-error" => {
                    assert!(matches!(result, Err(CoreError::InternalServerError)))
                }
                _ => assert!(
                    matches!(result, Err(CoreError::WebAuthnUnknownCredential)),
                    "{outcome}"
                ),
            }
        }
    }

    #[test]
    fn passkey_assertion_errors_distinguish_counter_signature_and_challenge_failures() {
        let webauthn = build_webauthn_client(passkey_rp_info()).unwrap();
        let key = passkey_signing_key();
        let credential_id = b"counter-credential";
        for scenario in ["counter", "signature", "challenge"] {
            let mut credential = webauthn_credential_for(credential_id, &key);
            if scenario == "counter" {
                credential.counter = 10;
            }
            let (options, state) = webauthn
                .start_passkey_authentication(&[Passkey::from(credential)])
                .unwrap();
            let challenge = if scenario == "challenge" {
                b"wrong-challenge".as_slice()
            } else {
                options.public_key.challenge.as_slice()
            };
            let mut assertion =
                signed_passkey_assertion(challenge, credential_id, &key, Uuid::new_v4());
            if scenario == "signature" {
                assertion.response.signature = vec![0; 70].into();
            }
            let error = webauthn
                .finish_passkey_authentication(&assertion, &state)
                .expect_err("invalid proof must fail");
            let reason = passkey_assertion_error(error);
            match scenario {
                "counter" => assert!(matches!(reason, CoreError::WebAuthnCounterRegression)),
                "signature" => assert!(matches!(reason, CoreError::WebAuthnInvalidAssertion)),
                "challenge" => assert!(matches!(reason, CoreError::WebAuthnChallengeFailed)),
                _ => unreachable!(),
            }
        }
        assert!(matches!(
            passkey_assertion_error(WebauthnError::InvalidRPOrigin),
            CoreError::WebAuthnInvalidAssertion
        ));
        assert!(matches!(
            passkey_assertion_error(WebauthnError::CredentialNotFound),
            CoreError::WebAuthnUnknownCredential
        ));
    }

    #[tokio::test]
    async fn username_assisted_passkey_refuses_a_different_user_handle() {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");
        let result =
            passkey_login_with_handle(&realm, owner, vec![], false, Some(Some(Uuid::new_v4())))
                .await;
        assert!(matches!(result, Err(CoreError::WebAuthnUnknownCredential)));
    }

    #[test]
    fn passkey_creation_requests_discoverability_and_user_verification() {
        let webauthn = build_webauthn_client(passkey_rp_info()).unwrap();
        let (mut challenge, _) = webauthn
            .start_passkey_registration(Uuid::new_v4(), "person@example.com", "Person", None)
            .unwrap();
        require_discoverable_passkey(&mut challenge);
        let json = serde_json::to_value(challenge).unwrap();
        let selection = &json["publicKey"]["authenticatorSelection"];
        assert_eq!(selection["residentKey"], "required");
        assert_eq!(selection["requireResidentKey"], true);
        assert_eq!(selection["userVerification"], "required");
        assert!(selection.get("authenticatorAttachment").is_none());
    }

    #[tokio::test]
    async fn passkey_authenticate_answers_the_otp_challenge_of_an_account_with_totp() {
        let realm = create_test_realm_with_name("passkey-realm");
        let owner = create_test_user_with_email(&realm, "owner@example.com");
        let credentials = vec![otp_credential(owner.id)];

        let output = passkey_login_of(&realm, owner, credentials, true)
            .await
            .expect("a user-verified passkey must not be asked for the TOTP code on top");

        assert!(
            output
                .login_url
                .starts_with("https://app.example/callback?code="),
            "the owner must be redirected with an authorization code: {}",
            output.login_url
        );
    }

    #[tokio::test]
    async fn passkey_authenticate_refuses_a_login_that_still_owes_a_required_action() {
        let realm = create_test_realm_with_name("passkey-realm");
        let mut owner = create_test_user_with_email(&realm, "owner@example.com");
        owner.required_actions = vec![RequiredAction::UpdatePassword];

        let result = passkey_login_of(&realm, owner, Vec::new(), false).await;

        assert!(
            matches!(result, Ok(ref out) if out.login_url.is_empty() && out.pending_actions.contains(&RequiredAction::UpdatePassword)),
            "a passkey must continue required actions without a code"
        );
    }

    fn expect_one_enrolled_passkey(builder: &mut TridentTestBuilder, user_id: Uuid, label: &[u8]) {
        let credential = webauthn_credential_for(label, &passkey_signing_key());
        let stored = stored_passkey_credential(user_id, credential);

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_public_key_credentials()
            .returning(move |_| {
                let credentials = vec![stored.clone()];
                Box::pin(async move { Ok(credentials) })
            });
    }

    fn expect_session_of(builder: &mut TridentTestBuilder, realm: &Realm, session_code: Uuid) {
        let session = auth_session_with_challenge_issued_at(realm, session_code, None);

        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = session.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });
    }

    #[tokio::test]
    async fn webauthn_request_options_refuses_an_authentication_session_of_another_realm() {
        let url_realm = create_test_realm_with_name("webauthn-options-realm");
        let session_realm = create_test_realm_with_name("neighbour-webauthn-options-realm");
        let caller = create_test_user_with_email(&url_realm, "caller@example.com");
        let session_code = Uuid::new_v4();

        let mut builder = TridentTestBuilder::new().with_realm_and_user(&url_realm, &caller);
        expect_one_enrolled_passkey(&mut builder, caller.id, b"request-options-credential");
        expect_session_of(&mut builder, &session_realm, session_code);

        let service = builder.build();

        let result = service
            .webauthn_public_key_request_options(
                Identity::User(caller),
                WebAuthnPublicKeyRequestOptionsInput {
                    realm_name: url_realm.name.clone(),
                    session_code: session_code.to_string(),
                    rp_info: passkey_rp_info(),
                },
            )
            .await;

        let error = match result {
            Ok(_) => {
                panic!("a challenge was issued through an authentication session of another realm")
            }
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::SessionNotFound),
            "the challenge must not be issued for an authentication session of another realm, \
             and the auth session mock carries no save expectation so reaching the write fails \
             this test at the write itself: {error:?}"
        );
    }

    #[tokio::test]
    async fn webauthn_request_options_issues_the_challenge_on_a_session_of_the_url_realm() {
        let realm = create_test_realm_with_name("webauthn-options-realm");
        let caller = create_test_user_with_email(&realm, "caller@example.com");
        let session_code = Uuid::new_v4();

        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &caller);
        expect_one_enrolled_passkey(&mut builder, caller.id, b"request-options-credential");
        expect_session_of(&mut builder, &realm, session_code);

        let saved = auth_session_with_challenge_issued_at(&realm, session_code, None);
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_save_webauthn_challenge()
            .withf(move |code, challenge| {
                *code == session_code && matches!(challenge, WebAuthnChallenge::Authentication(_))
            })
            .times(1)
            .returning(move |_, _| {
                let session = saved.clone();
                Box::pin(async move { Ok(session) })
            });

        let service = builder.build();

        let output = service
            .webauthn_public_key_request_options(
                Identity::User(caller),
                WebAuthnPublicKeyRequestOptionsInput {
                    realm_name: realm.name.clone(),
                    session_code: session_code.to_string(),
                    rp_info: passkey_rp_info(),
                },
            )
            .await
            .expect("a session of the url realm must still receive its challenge");

        assert!(
            output
                .0
                .public_key
                .allow_credentials
                .iter()
                .any(|credential| !credential.id.is_empty()),
            "the accepted call must list the enrolled passkey, otherwise the refusal above \
             would be satisfied by an empty challenge"
        );
    }

    #[tokio::test]
    async fn passkey_request_options_refuses_an_authentication_session_of_another_realm() {
        let url_realm = create_test_realm_with_name("passkey-options-realm");
        let session_realm = create_test_realm_with_name("neighbour-passkey-options-realm");
        let caller = create_test_user_with_email(&url_realm, "caller@example.com");
        let session_code = Uuid::new_v4();

        let mut builder = TridentTestBuilder::new();

        let resolved = url_realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        let named = caller.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_find_by_username()
            .returning(move |_, _| {
                let user = named.clone();
                Box::pin(async move { Ok(Some(user)) })
            });

        expect_one_enrolled_passkey(&mut builder, caller.id, b"passkey-options-credential");
        expect_session_of(&mut builder, &session_realm, session_code);

        let service = builder.build();

        let result = service
            .passkey_request_options(PasskeyRequestOptionsInput {
                realm_name: url_realm.name.clone(),
                session_code: session_code.to_string(),
                username: Some(caller.username.clone()),
                rp_info: passkey_rp_info(),
                related_origin: None,
            })
            .await;

        let error = match result {
            Ok(_) => panic!("a tokenless call planted a challenge on another realm's session"),
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::SessionNotFound),
            "this route takes no token at all, so an authentication session of another realm \
             must be refused before the challenge is written: {error:?}"
        );
    }

    #[tokio::test]
    async fn passkey_request_options_binds_the_account_during_sso_reauthentication() {
        let realm = create_test_realm_with_name("passkey-options-realm");
        let caller = create_test_user_with_email(&realm, "caller@example.com");
        let session_code = Uuid::new_v4();
        let mut session = auth_session_with_challenge_issued_at(&realm, session_code, None);
        session.reauth_session_id = Some(Uuid::new_v4());
        let mut builder = TridentTestBuilder::new().with_realm_and_user(&realm, &caller);
        let named = caller.clone();
        Arc::get_mut(&mut builder.user_repo)
            .unwrap()
            .expect_find_by_username()
            .returning(move |_, _| {
                let user = named.clone();
                Box::pin(async move { Ok(Some(user)) })
            });
        expect_one_enrolled_passkey(&mut builder, caller.id, b"reauth-passkey");
        let loaded = session.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = loaded.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });
        let caller_id = caller.id;
        Arc::get_mut(&mut builder.auth_session_repo).unwrap()
            .expect_save_webauthn_challenge()
            .withf(move |code, challenge| {
                let serialized = serde_json::to_value(challenge).unwrap();
                let restored: WebAuthnChallenge = serde_json::from_value(serialized).unwrap();
                *code == session_code && matches!(restored,
                    WebAuthnChallenge::AuthenticationForUser { user_id, .. } if user_id == caller_id)
            })
            .times(1)
            .returning(move |_, _| {
                let session = session.clone();
                Box::pin(async move { Ok(session) })
            });
        let options = builder
            .build()
            .passkey_request_options(PasskeyRequestOptionsInput {
                realm_name: realm.name,
                session_code: session_code.to_string(),
                username: Some(caller.username),
                rp_info: passkey_rp_info(),
                related_origin: None,
            })
            .await
            .expect("an existing SSO session does not block a fresh passkey ceremony");
        assert_eq!(options.0.public_key.allow_credentials.len(), 1);
    }

    #[tokio::test]
    async fn discoverable_passkey_request_options_refuses_a_session_of_another_realm() {
        let url_realm = create_test_realm_with_name("passkey-options-realm");
        let session_realm = create_test_realm_with_name("neighbour-passkey-options-realm");
        let session_code = Uuid::new_v4();

        let mut builder = TridentTestBuilder::new();

        let resolved = url_realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_name()
            .returning(move |_| {
                let realm = resolved.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        expect_session_of(&mut builder, &session_realm, session_code);

        let service = builder.build();

        let result = service
            .passkey_request_options(PasskeyRequestOptionsInput {
                realm_name: url_realm.name.clone(),
                session_code: session_code.to_string(),
                username: None,
                rp_info: passkey_rp_info(),
                related_origin: None,
            })
            .await;

        let error = match result {
            Ok(_) => panic!("a discoverable challenge landed on another realm's session"),
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::SessionNotFound),
            "the discoverable branch names no user at all, so the session realm is the only \
             thing standing between an anonymous caller and a neighbour's session: {error:?}"
        );
    }

    #[tokio::test]
    async fn webauthn_create_options_refuses_an_authentication_session_of_another_realm() {
        let owner_realm = create_test_realm_with_name("webauthn-create-options-realm");
        let session_realm = create_test_realm_with_name("neighbour-webauthn-create-realm");
        let caller = create_test_user_with_email(&owner_realm, "caller@example.com");
        let session_code = Uuid::new_v4();

        let mut builder = TridentTestBuilder::new();

        let owning = owner_realm.clone();
        let settings_realm_id = owner_realm.id;
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                Box::pin(async move { Ok(Some(RealmSetting::new(settings_realm_id, None))) })
            });

        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = owning.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });

        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_public_key_credentials()
            .returning(|_| Box::pin(async { Ok(Vec::new()) }));

        expect_session_of(&mut builder, &session_realm, session_code);

        let service = builder.build();

        let result = service
            .webauthn_public_key_create_options(
                Identity::User(caller),
                WebAuthnPublicKeyCreateOptionsInput {
                    session_code: session_code.to_string(),
                    rp_info: passkey_rp_info(),
                },
            )
            .await;

        let error = match result {
            Ok(_) => panic!("an enrolment challenge landed on another realm's session"),
            Err(error) => error,
        };

        assert!(
            matches!(error, CoreError::SessionNotFound),
            "this route reads no realm from its url, so the subject's own realm is what the \
             session must belong to: {error:?}"
        );
    }

    fn consent_admission(url: &str) -> MockLoginAdmissionPort {
        let url = url.to_string();
        let mut admission = MockLoginAdmissionPort::new();
        admission.expect_admit().times(1).returning(move |_| {
            let redirect_url = url.clone();
            Box::pin(async move { Ok(LoginAdmission::ConsentRequired { redirect_url }) })
        });
        admission
            .expect_account_passkey_rule()
            .returning(|_, _, _| Box::pin(async { Ok(PasskeyRule::NotApplicable) }));
        admission
    }

    #[tokio::test]
    async fn passkey_creation_options_keep_an_existing_enrollment_action() {
        let realm = create_test_realm_with_name("webauthn-create-options-realm");
        let mut caller = create_test_user_with_email(&realm, "caller@example.com");
        caller.required_actions = vec![RequiredAction::ConfigurePasskey];
        let session_code = Uuid::new_v4();
        let mut builder = TridentTestBuilder::new();
        let realm_id = realm.id;
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .returning(move |_| {
                Box::pin(async move { Ok(Some(RealmSetting::new(realm_id, None))) })
            });
        let owning = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = owning.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });
        expect_one_enrolled_passkey(&mut builder, caller.id, b"existing-passkey");
        expect_session_of(&mut builder, &realm, session_code);
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_remove_required_action()
            .never();
        let saved = auth_session_with_challenge_issued_at(&realm, session_code, None);
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_save_webauthn_challenge()
            .times(1)
            .returning(move |_, _| {
                let session = saved.clone();
                Box::pin(async move { Ok(session) })
            });
        let options = builder
            .build()
            .webauthn_public_key_create_options(
                Identity::User(caller),
                WebAuthnPublicKeyCreateOptionsInput {
                    session_code: session_code.to_string(),
                    rp_info: passkey_rp_info(),
                },
            )
            .await
            .expect("having an old passkey must not clear a new enrollment action");
        let json = serde_json::to_value(options.0).unwrap();
        assert_eq!(
            json["publicKey"]["excludeCredentials"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            json["publicKey"]["authenticatorSelection"]["residentKey"],
            "required"
        );
        assert_eq!(
            json["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
    }

    #[tokio::test]
    async fn optional_passkey_offer_can_start_enrollment_and_reaches_proof_validation() {
        let realm = create_test_realm_with_name("passwordless-offer");
        let mut caller = create_test_user_with_email(&realm, "caller@example.com");
        caller.email_verified = true;
        let mut settings = RealmSetting::new(realm.id, None);
        settings.passwordless_enabled = true;
        settings.passkey_enabled = true;
        let mut builder = TridentTestBuilder::new();
        expect_pending_step_lookups(&mut builder, caller.clone(), vec![], settings);
        let owning = realm.clone();
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .returning(move |_| {
                let realm = owning.clone();
                Box::pin(async move { Ok(Some(realm)) })
            });
        Arc::get_mut(&mut builder.user_required_action_repo)
            .unwrap()
            .expect_get_required_actions()
            .returning(|_| Box::pin(async { Ok(vec![]) }));
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_get_webauthn_public_key_credentials()
            .returning(|_| Box::pin(async { Ok(vec![]) }));
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_create_webauthn_credential()
            .never();
        let session_code = Uuid::new_v4();
        let (_, registration) = build_webauthn_client(passkey_rp_info())
            .unwrap()
            .start_passkey_registration(caller.id, "caller@example.com", "Caller", None)
            .unwrap();
        let session = AuthSession {
            webauthn_challenge: Some(WebAuthnChallenge::Registration(registration)),
            ..auth_session_with_challenge_issued_at(&realm, session_code, Some(Utc::now()))
        };
        let loaded = session.clone();
        let stored_challenge = session.webauthn_challenge.clone();
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_get_by_session_code()
            .returning(move |_| {
                let session = loaded.clone();
                Box::pin(async move { Ok(Unscoped::new(session)) })
            });
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_take_webauthn_challenge()
            .times(1)
            .returning(move |_| {
                let challenge = stored_challenge.clone();
                Box::pin(async move { Ok(challenge) })
            });
        Arc::get_mut(&mut builder.auth_session_repo)
            .unwrap()
            .expect_save_webauthn_challenge()
            .returning(move |_, _| {
                let session = session.clone();
                Box::pin(async move { Ok(session) })
            });
        let service = builder.build();
        service
            .webauthn_public_key_create_options(
                Identity::User(caller.clone()),
                WebAuthnPublicKeyCreateOptionsInput {
                    session_code: session_code.to_string(),
                    rp_info: passkey_rp_info(),
                },
            )
            .await
            .expect("an optional offer is sufficient to request creation options");
        let result = service
            .webauthn_public_key_create(Identity::User(caller), webauthn_create_input(session_code))
            .await;
        assert!(
            matches!(result, Err(CoreError::Invalid)),
            "an optional offer must reach proof validation, not fail the stored-action gate"
        );
    }

    #[tokio::test]
    async fn passkey_authentication_refuses_expired_completed_or_stale_ceremonies() {
        let realm = create_test_realm_with_name("passkey-realm");
        for invalid in [
            "expired",
            "completed",
            "code-issued",
            "missing-time",
            "stale",
            "future",
        ] {
            let fixture = passkey_assertion_fixture(&realm, Uuid::new_v4());
            let mut session = fixture.session;
            match invalid {
                "expired" => session.expires_at = Utc::now() - Duration::seconds(1),
                "completed" => session.authenticated = true,
                "code-issued" => session.code = Some("already-issued".into()),
                "missing-time" => session.webauthn_challenge_issued_at = None,
                "stale" => {
                    session.webauthn_challenge_issued_at = Some(Utc::now() - Duration::minutes(6))
                }
                "future" => {
                    session.webauthn_challenge_issued_at = Some(Utc::now() + Duration::minutes(1))
                }
                _ => unreachable!(),
            }
            let mut builder = TridentTestBuilder::new();
            let resolved = realm.clone();
            Arc::get_mut(&mut builder.realm_repo)
                .unwrap()
                .expect_get_by_name()
                .returning(move |_| {
                    let realm = resolved.clone();
                    Box::pin(async move { Ok(Some(realm)) })
                });
            Arc::get_mut(&mut builder.auth_session_repo)
                .unwrap()
                .expect_get_by_session_code()
                .returning(move |_| {
                    let session = session.clone();
                    Box::pin(async move { Ok(Unscoped::new(session)) })
                });
            Arc::get_mut(&mut builder.auth_session_repo)
                .unwrap()
                .expect_take_webauthn_challenge()
                .never();
            expect_no_authorization_code(&mut builder);
            assert!(
                builder
                    .build()
                    .passkey_authenticate(PasskeyAuthenticateInput {
                        realm_name: realm.name.clone(),
                        session_code: fixture.session_code.to_string(),
                        webapp_base_url: TEST_WEBAPP_URL.into(),
                        rp_info: passkey_rp_info(),
                        credential: fixture.assertion,
                        remember_me: false,
                    })
                    .await
                    .is_err(),
                "{invalid} ceremony must be refused"
            );
        }
    }

    fn refusing_admission() -> MockLoginAdmissionPort {
        let mut admission = MockLoginAdmissionPort::new();
        admission.expect_admit().times(1).returning(|_| {
            Box::pin(async { Err(CoreError::Forbidden("maintenance".to_string())) })
        });
        admission
    }

    const CONSENT_URL: &str =
        "https://app.example.com/realms/test-realm/authentication/consent?consent_token=abc";

    #[tokio::test]
    async fn a_login_that_needs_consent_gets_the_consent_page_and_no_code() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None);

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder
            .with_admission(consent_admission(CONSENT_URL))
            .build();
        let finish = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await
            .expect("a login owing only consent is not an error");

        let (url, sso_session) = finish.into_parts();
        assert_eq!(url, CONSENT_URL);
        assert!(
            sso_session.is_none(),
            "no SSO session is opened before the user has consented"
        );
    }

    #[tokio::test]
    async fn a_login_refused_by_the_admission_gets_no_code_and_no_session() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None);

        let user_id = user.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder.with_admission(refusing_admission()).build();
        let result = service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await;

        assert!(
            matches!(result, Err(CoreError::Forbidden(_))),
            "an admission refusal must stop the login: {result:?}"
        );
    }

    #[tokio::test]
    async fn the_admission_sees_the_user_the_session_and_the_webapp_url_of_the_login() {
        let mut builder = TridentTestBuilder::new();
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");
        let session = auth_session_with_challenge_issued_at(&realm, Uuid::new_v4(), None);

        let user_id = user.id;
        let session_id = session.id;
        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_authorization_code(&mut builder, session.clone());

        let mut admission = MockLoginAdmissionPort::new();
        admission
            .expect_admit()
            .withf(move |input| {
                input.user_id == user_id
                    && input.auth_session.id == session_id
                    && input.webapp_base_url == TEST_WEBAPP_URL
            })
            .times(1)
            .returning(|_| Box::pin(async { Ok(LoginAdmission::Proceed) }));

        let service = builder.with_admission(admission).build();
        service
            .store_auth_code_and_generate_login_url(
                &session,
                user_id,
                &RealmScope::from_realm(realm.clone()),
                &[],
                TEST_WEBAPP_URL,
            )
            .await
            .expect("an admitted login completes");
    }

    #[tokio::test]
    async fn verify_magic_link_hands_back_the_consent_page_when_consent_is_due() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let MagicLinkFixture {
            mut builder,
            token_id,
            session,
        } = magic_link_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);
        Arc::get_mut(&mut builder.magic_link_repo)
            .unwrap()
            .expect_delete_by_token_id()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = builder
            .with_admission(consent_admission(CONSENT_URL))
            .build();
        let output = service
            .verify_magic_link(VerifyMagicLinkInput {
                realm_name: "test".to_string(),
                browser_id: "test-browser".to_string(),
                user_agent: None,
                client_address: None,
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                magic_token_id: token_id,
                magic_token: "raw_token".to_string(),
            })
            .await
            .expect("the link itself is valid");

        assert_eq!(output.login_url, CONSENT_URL);
        assert!(output.sso_session.is_none());
    }

    #[tokio::test]
    async fn complete_password_reset_hands_back_the_consent_page_when_consent_is_due() {
        let realm = create_test_realm_with_name("test-realm");
        let user = create_test_user_with_email(&realm, "user@example.com");

        let PasswordResetFixture {
            mut builder,
            token_id,
            session,
        } = password_reset_fixture(&realm, &user);
        let browser_session = Some(session.id);

        expect_pending_step_lookups(
            &mut builder,
            user,
            Vec::new(),
            create_test_realm_setting(realm.id, false),
        );
        expect_no_authorization_code(&mut builder);

        let service = builder
            .with_user_access_revoked(1)
            .with_admission(consent_admission(CONSENT_URL))
            .build();
        let output = service
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.to_string(),
                browser_session,
                token_id,
                token: "raw_token".to_string(),
                new_password: "Str0ng!P@ssword#2024".to_string(),
            })
            .await
            .expect("the password reset itself succeeds");

        assert_eq!(output.login_url.as_deref(), Some(CONSENT_URL));
        assert!(output.sso_session.is_none());
    }

    #[tokio::test]
    async fn verify_magic_link_refuses_a_browser_that_does_not_hold_the_stored_session() {
        for browser_session in [None, Some(Uuid::new_v4())] {
            let realm = create_test_realm_with_name("test-realm");
            let user = create_test_user_with_email(&realm, "user@example.com");

            let MagicLinkFixture {
                mut builder,
                token_id,
                ..
            } = magic_link_fixture(&realm, &user);

            expect_pending_step_lookups(
                &mut builder,
                user,
                Vec::new(),
                create_test_realm_setting(realm.id, false),
            );
            expect_no_authorization_code(&mut builder);

            let service = builder.build();
            let result = service
                .verify_magic_link(VerifyMagicLinkInput {
                    realm_name: "test".to_string(),
                    browser_id: "test-browser".to_string(),
                    user_agent: None,
                    client_address: None,
                    webapp_base_url: TEST_WEBAPP_URL.to_string(),
                    browser_session,
                    magic_token_id: token_id,
                    magic_token: "raw_token".to_string(),
                })
                .await;

            assert!(
                matches!(result, Err(CoreError::MagicLinkBrowserMismatch)),
                "a link opened by a browser that did not request it must not log in: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn complete_password_reset_mints_no_code_for_a_browser_that_did_not_request_it() {
        for browser_session in [None, Some(Uuid::new_v4())] {
            let realm = create_test_realm_with_name("test-realm");
            let user = create_test_user_with_email(&realm, "user@example.com");

            let PasswordResetFixture {
                mut builder,
                token_id,
                ..
            } = password_reset_fixture(&realm, &user);

            expect_pending_step_lookups(
                &mut builder,
                user,
                Vec::new(),
                create_test_realm_setting(realm.id, false),
            );
            expect_no_authorization_code(&mut builder);

            let service = builder.with_user_access_revoked(1).build();
            let output = service
                .complete_password_reset(CompletePasswordResetInput {
                    webapp_base_url: TEST_WEBAPP_URL.to_string(),
                    browser_session,
                    token_id,
                    token: "raw_token".to_string(),
                    new_password: "Str0ng!P@ssword#2024".to_string(),
                })
                .await
                .expect("the password itself is still reset");

            assert!(
                output.login_url.is_none(),
                "no code may be minted on a session this browser does not hold"
            );
            assert!(output.sso_session.is_none());
        }
    }
    #[tokio::test]
    async fn passwordless_reset_uses_explicit_settings_and_never_writes_a_password() {
        let realm = create_test_realm_with_name("passwordless");
        assert!(
            realm.settings.is_none(),
            "get_by_id returns an unhydrated realm"
        );
        let rid = realm.id;
        let token_id = Uuid::new_v4();
        let token = PasswordResetToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            realm_id: rid.into(),
            token_id,
            token_hash: "valid-hash".into(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            auth_session_code: None,
        };
        let mut builder = TridentTestBuilder::new();
        Arc::get_mut(&mut builder.prt_repo)
            .unwrap()
            .expect_get_by_token_id()
            .return_once(move |_| Box::pin(async move { Ok(Some(token)) }));
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_verify_magic_token()
            .returning(|_, _| Box::pin(async { Ok(true) }));
        Arc::get_mut(&mut builder.password_policy_repo)
            .unwrap()
            .expect_find_by_realm_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_by_id()
            .return_once(move |_| Box::pin(async move { Ok(Some(realm)) }));
        Arc::get_mut(&mut builder.realm_repo)
            .unwrap()
            .expect_get_realm_settings()
            .withf(move |requested| *requested == rid)
            .returning(move |_| {
                let mut settings = RealmSetting::new(rid, None);
                settings.passwordless_enabled = true;
                Box::pin(async move { Ok(Some(settings)) })
            });
        Arc::get_mut(&mut builder.hasher_repo)
            .unwrap()
            .expect_hash_password()
            .never();
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_set_password_credential()
            .never();
        Arc::get_mut(&mut builder.credential_repo)
            .unwrap()
            .expect_delete_password_credential()
            .never();
        let result = builder
            .build()
            .complete_password_reset(CompletePasswordResetInput {
                webapp_base_url: TEST_WEBAPP_URL.into(),
                browser_session: None,
                token_id,
                token: "valid-token".into(),
                new_password: "Str0ng!P@ssword#2024".into(),
            })
            .await;
        assert!(matches!(result, Err(CoreError::Forbidden(_))));
    }

    #[tokio::test]
    async fn passwordless_passkey_enrollment_requires_verified_contact_before_challenge_or_write() {
        for email in [None, Some(""), Some("user@example.com")] {
            for complete in [false, true] {
                let realm = create_test_realm_with_name("passwordless");
                let mut user = create_test_user_with_email(&realm, "user@example.com");
                user.email = email.map(str::to_string);
                user.email_verified = email != Some("user@example.com");
                let rid = realm.id;
                let mut builder = TridentTestBuilder::new();
                Arc::get_mut(&mut builder.realm_repo)
                    .unwrap()
                    .expect_get_realm_settings()
                    .returning(move |_| {
                        let mut settings = RealmSetting::new(rid, None);
                        settings.passwordless_enabled = true;
                        Box::pin(async move { Ok(Some(settings)) })
                    });
                Arc::get_mut(&mut builder.auth_session_repo)
                    .unwrap()
                    .expect_save_webauthn_challenge()
                    .never();
                Arc::get_mut(&mut builder.credential_repo)
                    .unwrap()
                    .expect_create_webauthn_credential()
                    .never();
                let service = builder.build();
                let result = if complete {
                    service
                        .webauthn_public_key_create(
                            Identity::User(user),
                            webauthn_create_input(Uuid::new_v4()),
                        )
                        .await
                        .map(|_| ())
                } else {
                    service
                        .webauthn_public_key_create_options(
                            Identity::User(user),
                            WebAuthnPublicKeyCreateOptionsInput {
                                session_code: Uuid::new_v4().to_string(),
                                rp_info: passkey_rp_info(),
                            },
                        )
                        .await
                        .map(|_| ())
                };
                assert!(matches!(result, Err(CoreError::Forbidden(_))));
            }
        }
    }
}
