//! The credential domain now lives in the shared `ferriskey-domain` crate — entities (backed by
//! `webauthn_rs` types), ports and the generic `CredentialServiceImpl` (pure business logic, no
//! SeaORM). The SeaORM-backed repository stays in `core` under `infrastructure/`. Re-exported here
//! so existing `crate::domain::credential::*` call sites keep compiling.
pub use ferriskey_domain::credential::*;

/// Aster: the `credential_created` security event for a passkey added to an
/// account. `via` is `sign_in` (enrolment the login asked for) or `account`
/// (the account page). The details name no key material.
pub(crate) fn passkey_enrolled_event(
    realm_id: ferriskey_domain::realm::RealmId,
    user_id: uuid::Uuid,
    credential_id: uuid::Uuid,
    via: &str,
) -> crate::domain::seawatch::entities::SecurityEvent {
    use crate::domain::seawatch::entities::{EventStatus, SecurityEvent, SecurityEventType};
    SecurityEvent::new(
        realm_id,
        SecurityEventType::CredentialCreated,
        EventStatus::Success,
        user_id,
    )
    .with_target("credential".to_string(), credential_id, None)
    .with_details(serde_json::json!({
        "credential_type": entities::CredentialType::WebAuthnPublicKeyCredential.to_string(),
        "via": via,
    }))
}
