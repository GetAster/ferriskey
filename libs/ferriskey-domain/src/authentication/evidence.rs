//! Server-observed proof facts. Never populate these from request hints or protocol mappers.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationEvidence {
    pub authenticated_at: Option<i64>,
    #[serde(flatten)]
    pub method: AuthenticationProof,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub otp_verified: bool,
    /// The `acr` the code's tokens asserted, recorded when the code is
    /// exchanged and kept with the refresh lineage, so a refresh asserts what
    /// the code asserted. For a passkey that answered an essential request not
    /// naming `phr` it is the requested value (for example `2`). `None` (a
    /// session, or a refresh row from before release 21) falls back to `phr`
    /// for a passkey and to the session's level otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserted_acr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AuthenticationProof {
    Passkey {
        credential: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        aaguid: Option<String>,
        uv: bool,
    },
    EmailLink,
    Federated {
        provider: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream_iss: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream_sub: Option<String>,
    },
    Password,
    Otp,
}

impl AuthenticationEvidence {
    pub fn new(method: AuthenticationProof) -> Self {
        Self {
            authenticated_at: Some(chrono::Utc::now().timestamp()),
            method,
            otp_verified: false,
            asserted_acr: None,
        }
    }
    /// The level of assurance this proof reaches on its own, in upstream's
    /// terms. A token never claims more than its own login proved, whatever
    /// its session reached later.
    pub fn level(&self) -> crate::authentication::assurance::LevelOfAssurance {
        use crate::authentication::assurance::{AuthenticationFactor, FactorUse, LevelOfAssurance};
        // Upstream counts a WebAuthn key as two factors because it assumes user
        // verification; the proof records whether it happened.
        if matches!(self.method, AuthenticationProof::Passkey { uv: false, .. }) {
            return LevelOfAssurance::SingleFactor;
        }
        let mut factors = vec![FactorUse::now(match self.method {
            AuthenticationProof::Passkey { .. } => AuthenticationFactor::SyncedKey,
            AuthenticationProof::EmailLink => AuthenticationFactor::MagicLink,
            AuthenticationProof::Federated { .. } => AuthenticationFactor::IdentityProvider,
            AuthenticationProof::Password => AuthenticationFactor::Password,
            AuthenticationProof::Otp => AuthenticationFactor::Otp,
        })];
        if self.otp_verified {
            factors.push(FactorUse::now(AuthenticationFactor::Otp));
        }
        LevelOfAssurance::of(&factors).unwrap_or(LevelOfAssurance::SingleFactor)
    }

    pub fn phishing_resistant(&self) -> bool {
        matches!(self.method, AuthenticationProof::Passkey { .. })
    }
    pub fn claims(&self) -> HashMap<String, serde_json::Value> {
        use serde_json::json;
        let mut claims = HashMap::new();
        let mut amr = match &self.method {
            AuthenticationProof::Passkey { uv: true, .. } => vec!["pop", "user", "mfa"],
            AuthenticationProof::Passkey { uv: false, .. } => vec!["pop", "user"],
            AuthenticationProof::EmailLink | AuthenticationProof::Otp => vec!["otp"],
            AuthenticationProof::Password => vec!["pwd"],
            AuthenticationProof::Federated { .. } => vec![],
        };
        if self.otp_verified && !amr.contains(&"otp") {
            amr.push("otp");
        }
        if self.otp_verified && matches!(self.method, AuthenticationProof::Password) {
            amr.push("mfa");
        }
        if !amr.is_empty() {
            claims.insert("amr".into(), json!(amr));
        }
        if self.phishing_resistant() {
            claims.insert("acr".into(), json!("phr"));
        }
        claims.insert(
            "aster_auth".into(),
            serde_json::to_value(&self.method).expect("proof serializes"),
        );
        if let Some(authenticated_at) = self.authenticated_at {
            claims.insert("auth_time".into(), json!(authenticated_at));
        }
        claims
    }
}

/// The `acr`, `amr` and `aster_auth` a token carries. The server-observed
/// evidence decides `amr` and `aster_auth` (the published per-method shapes)
/// and names a passkey `phr`; otherwise `acr` is the level upstream's factor
/// tracking reached. An `acr` recorded in the evidence at the code exchange
/// (`asserted_acr`) wins, so a refresh repeats the code's.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EmittedAuthentication {
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
    pub aster_auth: Option<serde_json::Value>,
}

impl EmittedAuthentication {
    pub fn of(
        context: Option<&crate::authentication::assurance::AuthenticationContext>,
        evidence: Option<&AuthenticationEvidence>,
    ) -> Self {
        use crate::authentication::assurance::PHISHING_RESISTANT_ACR;

        let context_acr = context.map(|context| context.acr.clone());
        let Some(evidence) = evidence else {
            return Self {
                acr: context_acr,
                amr: context
                    .filter(|context| !context.amr.is_empty())
                    .map(|context| context.amr.iter().map(|amr| amr.to_string()).collect()),
                aster_auth: None,
            };
        };

        let mut claims = evidence.claims();
        let acr = if evidence.phishing_resistant() {
            Some(
                evidence
                    .asserted_acr
                    .clone()
                    .unwrap_or_else(|| PHISHING_RESISTANT_ACR.to_string()),
            )
        } else {
            use crate::authentication::assurance::LevelOfAssurance;
            let proven = evidence.level();
            // The code's `acr`, recorded at the exchange, else the session's
            // level; either is capped at what the proof reached.
            evidence
                .asserted_acr
                .clone()
                .or(context_acr)
                .map(|acr| match acr.as_str() {
                    PHISHING_RESISTANT_ACR | "2" if proven < LevelOfAssurance::MultiFactor => {
                        LevelOfAssurance::SingleFactor.acr().to_string()
                    }
                    PHISHING_RESISTANT_ACR => LevelOfAssurance::MultiFactor.acr().to_string(),
                    _ => acr,
                })
        };

        Self {
            acr,
            amr: claims
                .remove("amr")
                .and_then(|amr| serde_json::from_value(amr).ok()),
            aster_auth: claims.remove("aster_auth"),
        }
    }
}

/// The `acr` that answers an essential request (OIDC Core 5.5.1.1), or
/// `None` when the login's proof meets none of its values.
///
/// - Values the realm does not know are ignored; none left means unmet.
/// - `phr` is met only by a passkey, and a passkey answers `phr` whenever
///   the request names it, wherever it stands in the list.
/// - Otherwise the most preferred value whose level the proof reaches. A
///   passkey reaches level 2 with user verification; an email link never
///   does, so it never answers `2`.
pub fn essential_acr_answer(
    values: &[String],
    map: &crate::authentication::assurance::AcrLoaMap,
    evidence: Option<&AuthenticationEvidence>,
) -> Option<String> {
    use crate::authentication::assurance::PHISHING_RESISTANT_ACR;

    let evidence = evidence?;
    if evidence.phishing_resistant() && values.iter().any(|v| v == PHISHING_RESISTANT_ACR) {
        return Some(PHISHING_RESISTANT_ACR.to_string());
    }
    let proven = evidence.level();
    values
        .iter()
        .filter(|v| v.as_str() != PHISHING_RESISTANT_ACR)
        .find(|v| map.level_of(v).is_some_and(|level| level <= proven))
        .cloned()
}

/// Requirements remain attached to the authorization transaction through every continuation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationRequirements {
    pub essential_acr: Option<Vec<String>>,
    pub preferred_acr: Vec<String>,
    pub max_age: Option<u64>,
    pub requested_at: i64,
}
impl AuthenticationRequirements {
    pub fn parse(
        claims: Option<&str>,
        acr_values: Option<&str>,
        max_age: Option<i64>,
        now: i64,
    ) -> Result<Self, &'static str> {
        let max_age = max_age
            .map(|n| u64::try_from(n).map_err(|_| "negative max_age"))
            .transpose()?;
        let mut result = Self {
            max_age,
            requested_at: now,
            preferred_acr: acr_values
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            ..Self::default()
        };
        if let Some(claims) = claims {
            let claims: serde_json::Value =
                serde_json::from_str(claims).map_err(|_| "invalid claims JSON")?;
            if !claims.is_object() {
                return Err("claims must be an object");
            }
            if claims
                .get("id_token")
                .is_some_and(|v| !v.is_object() && !v.is_null())
            {
                return Err("id_token claims must be an object");
            }
            if let Some(acr) = claims.get("id_token").and_then(|v| v.get("acr")) {
                if !acr.is_object() && !acr.is_null() {
                    return Err("acr request must be an object");
                }
                if acr.get("essential").is_some_and(|v| !v.is_boolean()) {
                    return Err("essential must be a boolean");
                }
                if acr.get("value").is_some() && acr.get("values").is_some() {
                    return Err("acr cannot specify both value and values");
                }
                if acr.get("essential").and_then(|v| v.as_bool()) == Some(true) {
                    let values = if let Some(value) = acr.get("value") {
                        vec![
                            value
                                .as_str()
                                .ok_or("acr value must be a string")?
                                .to_owned(),
                        ]
                    } else if let Some(values) = acr.get("values") {
                        values
                            .as_array()
                            .ok_or("acr values must be an array")?
                            .iter()
                            .map(|v| {
                                v.as_str()
                                    .map(str::to_owned)
                                    .ok_or("acr value must be a string")
                            })
                            .collect::<Result<Vec<_>, _>>()?
                    } else {
                        vec!["phr".to_owned()]
                    };
                    result.essential_acr = Some(values);
                }
            }
        }
        Ok(result)
    }
    pub fn satisfied(
        &self,
        evidence: Option<&AuthenticationEvidence>,
        now: i64,
        map: &crate::authentication::assurance::AcrLoaMap,
    ) -> bool {
        use crate::authentication::assurance::PHISHING_RESISTANT_ACR;
        // The `phr` gate only: an essential request listing `phr` beside no
        // other value the realm knows needs a passkey, whatever else it lists.
        // Every other essential value is checked against the session's factors
        // where the code is issued and exchanged (`AcrRequest::is_satisfied_by`),
        // and a request naming no known value is refused at authorization.
        if let Some(values) = &self.essential_acr
            && values.iter().any(|v| v == PHISHING_RESISTANT_ACR)
            && !evidence.is_some_and(AuthenticationEvidence::phishing_resistant)
            && !values
                .iter()
                .any(|v| v != PHISHING_RESISTANT_ACR && map.level_of(v).is_some())
        {
            return false;
        }
        if let Some(max_age) = self.max_age {
            let Some(evidence) = evidence else {
                return false;
            };
            let Some(authenticated_at) = evidence.authenticated_at else {
                return false;
            };
            if authenticated_at > now {
                return false;
            }
            if max_age == 0 {
                return authenticated_at >= self.requested_at;
            }
            if now.saturating_sub(authenticated_at) as u64 > max_age {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::authentication::assurance::AcrLoaMap;
    fn map() -> AcrLoaMap {
        AcrLoaMap::default()
    }

    use super::*;
    fn passkey(uv: bool) -> AuthenticationEvidence {
        AuthenticationEvidence {
            authenticated_at: Some(100),
            method: AuthenticationProof::Passkey {
                credential: "hashed".into(),
                aaguid: None,
                uv,
            },
            otp_verified: false,
            asserted_acr: None,
        }
    }
    #[test]
    fn passkey_claims_describe_presence_and_verification_separately() {
        assert_eq!(
            passkey(false).claims()["amr"],
            serde_json::json!(["pop", "user"])
        );
        assert_eq!(
            passkey(true).claims()["amr"],
            serde_json::json!(["pop", "user", "mfa"])
        );
        assert_eq!(passkey(false).claims()["acr"], "phr");
        assert!(passkey(true).claims()["aster_auth"].get("aaguid").is_none());
    }
    #[test]
    fn email_and_federation_cannot_claim_phishing_resistance() {
        let email = AuthenticationEvidence::new(AuthenticationProof::EmailLink).claims();
        assert_eq!(email["amr"], serde_json::json!(["otp"]));
        assert!(!email.contains_key("acr"));
        let social = AuthenticationEvidence::new(AuthenticationProof::Federated {
            provider: "google".into(),
            upstream_iss: None,
            upstream_sub: None,
        })
        .claims();
        assert!(!social.contains_key("amr"));
        assert!(!social.contains_key("acr"));
        assert!(social["aster_auth"].get("upstream_iss").is_none());
    }
    #[test]
    fn essential_claim_and_freshness_are_both_enforced() {
        let requirements = AuthenticationRequirements::parse(
            Some(r#"{"id_token":{"acr":{"essential":true,"values":["phr"]}}}"#),
            None,
            Some(300),
            101,
        )
        .unwrap();
        assert!(requirements.satisfied(Some(&passkey(true)), 400, &map()));
        assert!(!requirements.satisfied(Some(&passkey(true)), 401, &map()));
        assert!(!requirements.satisfied(None, 101, &map()));
        assert!(!requirements.satisfied(
            Some(&AuthenticationEvidence::new(AuthenticationProof::EmailLink)),
            101,
            &map()
        ));
    }
    #[test]
    fn preferences_are_not_essential_and_other_essential_values_are_upstreams() {
        assert!(
            AuthenticationRequirements::parse(None, Some("phr"), None, 0)
                .unwrap()
                .satisfied(None, 0, &map())
        );
        let req = AuthenticationRequirements::parse(
            Some(r#"{"id_token":{"acr":{"essential":true,"value":"phrh"}}}"#),
            None,
            None,
            0,
        )
        .unwrap();
        // No `phr` listed: not this gate's to refuse. A request naming no value
        // the realm knows is refused at the authorization endpoint.
        assert!(req.satisfied(Some(&passkey(true)), 100, &map()));
        let only_phr = AuthenticationRequirements::parse(
            Some(r#"{"id_token":{"acr":{"essential":true,"values":["phr"]}}}"#),
            None,
            None,
            0,
        )
        .unwrap();
        let password = AuthenticationEvidence {
            authenticated_at: Some(100),
            method: AuthenticationProof::Password,
            otp_verified: true,
            asserted_acr: None,
        };
        assert!(!only_phr.satisfied(Some(&password), 100, &map()));
    }
    #[test]
    fn zero_max_age_means_authenticate_for_this_transaction() {
        let req = AuthenticationRequirements::parse(None, None, Some(0), 101).unwrap();
        assert!(!req.satisfied(Some(&passkey(true)), 102, &map()));
        let mut fresh = passkey(true);
        fresh.authenticated_at = Some(101);
        assert!(req.satisfied(Some(&fresh), 102, &map()));
        assert!(!req.satisfied(Some(&fresh), 100, &map()));
        assert!(AuthenticationRequirements::parse(None, None, Some(-1), 0).is_err());
    }
    #[test]
    fn serialization_roundtrip_preserves_time_and_proofs() {
        let evidence = passkey(true);
        let json = serde_json::to_value(&evidence).unwrap();
        assert_eq!(
            serde_json::from_value::<AuthenticationEvidence>(json).unwrap(),
            evidence
        );
    }
    #[test]
    fn federation_without_upstream_authentication_time_cannot_prove_freshness() {
        let evidence = AuthenticationEvidence {
            authenticated_at: None,
            method: AuthenticationProof::Federated {
                provider: "google".into(),
                upstream_iss: Some("https://accounts.google.com".into()),
                upstream_sub: Some("subject".into()),
            },
            otp_verified: false,
            asserted_acr: None,
        };
        assert!(!evidence.claims().contains_key("auth_time"));
        let requirements = AuthenticationRequirements::parse(None, None, Some(300), 100).unwrap();
        assert!(!requirements.satisfied(Some(&evidence), 100, &map()));
    }

    #[test]
    fn malformed_essential_claim_is_not_silently_downgraded() {
        for request in [
            r#"{"id_token":{"acr":{"essential":"true","values":["phr"]}}}"#,
            r#"{"id_token":{"acr":{"essential":true,"value":"phr","values":["phr"]}}}"#,
        ] {
            assert!(AuthenticationRequirements::parse(Some(request), None, None, 0).is_err());
        }
    }

    mod emitted {
        use super::*;
        use crate::authentication::assurance::{
            AcrLoaMap, AcrRequest, AuthenticationContext, AuthenticationFactor, FactorUse,
        };

        fn context(factors: &[AuthenticationFactor]) -> AuthenticationContext {
            let used: Vec<FactorUse> = factors.iter().copied().map(FactorUse::now).collect();
            AuthenticationContext::resolve(&used, &AcrLoaMap::default(), &AcrRequest::default())
                .unwrap()
        }

        fn evidence(method: AuthenticationProof) -> AuthenticationEvidence {
            AuthenticationEvidence {
                authenticated_at: Some(100),
                method,
                otp_verified: false,
                asserted_acr: None,
            }
        }

        #[test]
        fn a_verified_passkey_is_phr_with_the_published_amr() {
            let emitted = EmittedAuthentication::of(
                Some(&context(&[AuthenticationFactor::SyncedKey])),
                Some(&passkey(true)),
            );
            assert_eq!(emitted.acr.as_deref(), Some("phr"));
            assert_eq!(
                emitted.amr,
                Some(vec!["pop".into(), "user".into(), "mfa".into()])
            );
            assert_eq!(emitted.aster_auth.unwrap()["method"], "passkey");
        }

        #[test]
        fn an_email_link_is_never_level_two() {
            let emitted = EmittedAuthentication::of(
                Some(&context(&[
                    AuthenticationFactor::MagicLink,
                    AuthenticationFactor::Otp,
                ])),
                Some(&evidence(AuthenticationProof::EmailLink)),
            );
            assert_eq!(emitted.acr.as_deref(), Some("1"));
            assert_eq!(emitted.amr, Some(vec!["otp".into()]));
            assert_eq!(emitted.aster_auth.unwrap()["method"], "email_link");
        }

        #[test]
        fn a_federated_sign_in_carries_no_amr() {
            let emitted = EmittedAuthentication::of(
                Some(&context(&[AuthenticationFactor::IdentityProvider])),
                Some(&evidence(AuthenticationProof::Federated {
                    provider: "google".into(),
                    upstream_iss: None,
                    upstream_sub: None,
                })),
            );
            assert_eq!(emitted.acr.as_deref(), Some("1"));
            assert_eq!(emitted.amr, None);
            assert_eq!(emitted.aster_auth.unwrap()["method"], "federated");
        }

        #[test]
        fn a_session_raised_later_does_not_raise_an_email_link_token() {
            let emitted = EmittedAuthentication::of(
                Some(&context(&[AuthenticationFactor::SyncedKey])),
                Some(&evidence(AuthenticationProof::EmailLink)),
            );
            assert_eq!(emitted.acr.as_deref(), Some("1"));
        }

        #[test]
        fn without_evidence_upstream_context_is_used() {
            let emitted = EmittedAuthentication::of(
                Some(&context(&[
                    AuthenticationFactor::Password,
                    AuthenticationFactor::Otp,
                ])),
                None,
            );
            assert_eq!(emitted.acr.as_deref(), Some("2"));
            assert_eq!(
                emitted.amr,
                Some(vec!["pwd".into(), "otp".into(), "mfa".into()])
            );
            assert_eq!(emitted.aster_auth, None);
        }
    }

    fn essential(values: &[&str]) -> AuthenticationRequirements {
        let values: Vec<String> = values.iter().map(|v| format!("\"{v}\"")).collect();
        AuthenticationRequirements::parse(
            Some(&format!(
                r#"{{"id_token":{{"acr":{{"essential":true,"values":[{}]}}}}}}"#,
                values.join(",")
            )),
            None,
            None,
            0,
        )
        .unwrap()
    }

    fn answer(values: &[&str], evidence: &AuthenticationEvidence) -> Option<String> {
        let values: Vec<String> = values.iter().map(|v| v.to_string()).collect();
        essential_acr_answer(&values, &map(), Some(evidence))
    }

    /// Release 20 let a password login through `[phr, <unknown>]`.
    #[test]
    fn phr_beside_an_unknown_value_still_needs_a_passkey() {
        let password = AuthenticationEvidence::new(AuthenticationProof::Password);
        let email = AuthenticationEvidence::new(AuthenticationProof::EmailLink);
        let request = essential(&["phr", "urn:example:unknown"]);
        assert!(!request.satisfied(Some(&password), 0, &map()));
        assert!(!request.satisfied(Some(&email), 0, &map()));
        assert!(request.satisfied(Some(&passkey(true)), 0, &map()));
        assert_eq!(
            answer(&["phr", "urn:example:unknown"], &passkey(true)).as_deref(),
            Some("phr")
        );
    }

    /// Release 20 answered an essential `[2]` passkey login with `phr`.
    #[test]
    fn a_passkey_answers_an_essential_request_without_phr_with_a_requested_value() {
        assert_eq!(answer(&["2"], &passkey(true)).as_deref(), Some("2"));
        let mut proof = passkey(true);
        proof.asserted_acr = answer(&["2"], &proof);
        let emitted = EmittedAuthentication::of(None, Some(&proof));
        assert_eq!(emitted.acr.as_deref(), Some("2"));
        assert_eq!(
            emitted.amr,
            Some(vec![
                "pop".to_string(),
                "user".to_string(),
                "mfa".to_string()
            ])
        );
        assert_eq!(emitted.aster_auth.as_ref().unwrap()["method"], "passkey");
        // Without user verification a passkey does not reach level 2.
        assert_eq!(answer(&["2"], &passkey(false)), None);
    }

    #[test]
    fn a_passkey_answers_phr_wherever_the_request_lists_it() {
        assert_eq!(
            answer(&["2", "phr"], &passkey(true)).as_deref(),
            Some("phr")
        );
        assert_eq!(
            answer(&["phr", "2"], &passkey(true)).as_deref(),
            Some("phr")
        );
        assert_eq!(
            answer(&["1", "phr"], &passkey(false)).as_deref(),
            Some("phr")
        );
    }

    #[test]
    fn an_email_link_never_answers_level_two() {
        let email = AuthenticationEvidence::new(AuthenticationProof::EmailLink);
        assert_eq!(answer(&["2"], &email), None);
        assert_eq!(answer(&["2", "1"], &email).as_deref(), Some("1"));
        let mut email_and_otp = email.clone();
        email_and_otp.otp_verified = true;
        assert_eq!(answer(&["2"], &email_and_otp), None);
    }

    #[test]
    fn no_known_value_left_is_unmet() {
        assert_eq!(answer(&["urn:example:unknown"], &passkey(true)), None);
        let password = AuthenticationEvidence::new(AuthenticationProof::Password);
        assert!(!essential(&["urn:example:unknown", "phr"]).satisfied(Some(&password), 0, &map()));
        assert!(!essential(&["phr"]).satisfied(None, 0, &map()));
        // `phr` beside a value the realm knows leaves that value to the level check.
        assert!(essential(&["phr", "1"]).satisfied(Some(&password), 0, &map()));
        // No `phr` listed, no evidence (a registration): the level check decides.
        assert!(essential(&["1"]).satisfied(None, 0, &map()));
    }

    #[test]
    fn a_recorded_acr_wins_over_the_session_level_and_stays_capped() {
        use crate::authentication::assurance::AuthenticationContext;
        let context = AuthenticationContext {
            acr: "2".to_string(),
            amr: vec!["pwd", "otp", "mfa"],
        };
        let mut password_and_otp = AuthenticationEvidence::new(AuthenticationProof::Password);
        password_and_otp.otp_verified = true;
        password_and_otp.asserted_acr = Some("1".to_string());
        let emitted = EmittedAuthentication::of(Some(&context), Some(&password_and_otp));
        assert_eq!(emitted.acr.as_deref(), Some("1"));
        let mut email = AuthenticationEvidence::new(AuthenticationProof::EmailLink);
        email.asserted_acr = Some("2".to_string());
        let emitted = EmittedAuthentication::of(Some(&context), Some(&email));
        assert_eq!(emitted.acr.as_deref(), Some("1"));
    }

    #[test]
    fn without_an_essential_request_a_passkey_asserts_phr() {
        let emitted = EmittedAuthentication::of(None, Some(&passkey(true)));
        assert_eq!(emitted.acr.as_deref(), Some("phr"));
    }
}
