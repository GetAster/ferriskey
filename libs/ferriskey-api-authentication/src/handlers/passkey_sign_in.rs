//! Passkey sign-in run by a client on its own web origin.
//!
//! The client's page sends its authorization request to `start`, runs the
//! WebAuthn ceremony itself (a related origin request against this relying
//! party) and sends the assertion to `finish`, which answers with the
//! client's redirect carrying the authorization code. Nothing here reads or
//! sets a cookie: the transaction travels in the request body. Anything the
//! ceremony cannot settle (consent, a required action) sends the client back
//! to the ordinary browser sign-in.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, header::ORIGIN},
};
use ferriskey_api_core::api_entities::api_error::{ApiError, ApiErrorBody};
use ferriskey_api_core::app_state::AppState;
use ferriskey_api_core::request_context::RequestContext;
use ferriskey_api_core::url::{FullUrl, WebappUrl};
use ferriskey_core::domain::authentication::entities::AuthInput;
use ferriskey_core::domain::authentication::evidence::AuthenticationRequirements;
use ferriskey_core::domain::authentication::ports::AuthService;
use ferriskey_core::domain::client::entities::web_origin::Origin;
use ferriskey_core::domain::trident::ports::{
    PasskeyAuthenticateInput, PasskeyRequestOptionsInput, PublicKeyCredential, TridentService,
    WebAuthnRpInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::handlers::auth::AuthRequest;
use crate::handlers::authorization_server_metadata::realm_issuer;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartResponse {
    /// Names this sign-in in `finish`. Single use; it expires with the
    /// challenge.
    pub transaction: String,
    /// `PublicKeyCredentialRequestOptionsJSON` for `navigator.credentials.get`.
    /// No mediation: the ceremony answers a click, so the browser shows its
    /// modal prompt rather than passkey autofill.
    pub public_key: Value,
}

/// The authorization request as the client's page sends it: the authorize
/// URL's query parameters as a JSON object, so every value may be a string
/// (`Object.fromEntries(url.searchParams)`). Read exactly as `/authorize`
/// reads its query.
fn authorization_request(body: Map<String, Value>) -> Result<AuthRequest, ApiError> {
    let mut query = Vec::with_capacity(body.len());
    for (key, value) in body {
        let value = match value {
            Value::String(value) => value,
            Value::Number(value) => value.to_string(),
            Value::Null => continue,
            _ => {
                return Err(ApiError::BadRequest(ApiErrorBody::new(
                    "Authorization parameters must be strings",
                    "invalid_request",
                )));
            }
        };
        query.push((key, value));
    }
    let query = serde_urlencoded::to_string(query)
        .map_err(|_| ApiError::BadRequest("Invalid authorization request".into()))?;
    serde_urlencoded::from_str(&query).map_err(|_| {
        ApiError::BadRequest(ApiErrorBody::new(
            "Invalid authorization request",
            "invalid_request",
        ))
    })
}

#[derive(Debug, Deserialize)]
pub struct FinishRequest {
    pub transaction: String,
    pub credential: PublicKeyCredential,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "next", rename_all = "lowercase")]
pub enum FinishResponse {
    /// Navigate to `url`: the client's redirect URI with `code` and `state`.
    Redirect { url: String },
    /// The ceremony succeeded but the sign-in needs more than it can show;
    /// start the ordinary browser sign-in instead.
    Browser,
}

fn refused(message: &'static str, reason: &'static str) -> ApiError {
    ApiError::Forbidden(ApiErrorBody::new(message, reason))
}

/// The request's `Origin` header, when it names a configured origin of
/// `realm` (for `start`, the origin of the requesting client).
fn request_origin(
    headers: &HeaderMap,
    state: &AppState,
    realm: &str,
    client_id: Option<&str>,
) -> Result<Origin, ApiError> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Origin::try_from(v).ok())
        .ok_or_else(|| refused("This origin may not sign in here", "origin_not_allowed"))?;
    let allowed = match client_id {
        Some(client_id) => state.passkey_sign_in.origin_for(realm, client_id) == Some(&origin),
        None => state.passkey_sign_in.allows(realm, &origin),
    };
    if !allowed {
        return Err(refused(
            "This origin may not sign in here",
            "origin_not_allowed",
        ));
    }
    Ok(origin)
}

/// The relying party is this server's own (the passkeys are registered to
/// it); the client's origin is accepted only by the challenge `start` issues.
fn rp_info(webapp_url: &str) -> Result<WebAuthnRpInfo, ApiError> {
    let url = Url::parse(webapp_url)
        .map_err(|_| ApiError::InternalServerError("Invalid webapp URL".into()))?;
    let rp_id = url
        .host_str()
        .ok_or_else(|| ApiError::InternalServerError("Invalid webapp URL".into()))?
        .to_string();
    Ok(WebAuthnRpInfo {
        rp_id,
        allowed_origin: url.origin().ascii_serialization(),
    })
}

pub async fn passkey_sign_in_start(
    Path(realm_name): Path<String>,
    State(state): State<AppState>,
    FullUrl(_, base_url): FullUrl,
    WebappUrl(webapp_url): WebappUrl,
    context: RequestContext,
    headers: HeaderMap,
    Json(body): Json<Map<String, Value>>,
) -> Result<Json<StartResponse>, ApiError> {
    let params = authorization_request(body)?;
    let origin = request_origin(&headers, &state, &realm_name, Some(&params.client_id))?;

    let prompt: Vec<&str> = params
        .prompt
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    if prompt.contains(&"none") {
        return Err(ApiError::BadRequest(ApiErrorBody::new(
            "prompt=none never shows a passkey prompt",
            "prompt_none_unsupported",
        )));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ApiError::InternalServerError("Clock error".into()))?
        .as_secs() as i64;
    let auth_requirements = AuthenticationRequirements::parse(
        params.claims.as_deref(),
        params.acr_values.as_deref(),
        params.max_age,
        now,
    )
    .map_err(|_| ApiError::BadRequest("Invalid authentication requirements".into()))?;

    // Upstream's acr request, as the authorization endpoint reads it.
    let (acr_values, acr_essential) =
        super::auth::requested_acr(params.acr_values.as_deref(), params.claims.as_deref())
            .ok_or_else(|| ApiError::BadRequest("Invalid acr request".into()))?;

    let issuer = realm_issuer(&base_url, &state.args.server.root_path, &realm_name);
    let started = state
        .service
        .auth(AuthInput {
            auth_requirements: Some(auth_requirements),
            client_id: params.client_id.clone(),
            realm_name: realm_name.clone(),
            redirect_uri: params.redirect_uri.clone(),
            response_type: params.response_type.clone(),
            scope: params.scope.clone(),
            state: params.state.clone(),
            nonce: params.nonce.clone(),
            code_challenge: params.code_challenge.clone(),
            code_challenge_method: params.code_challenge_method.clone(),
            ip_address: context.ip_address,
            user_agent: context.user_agent,
            prompt_consent: prompt.contains(&"consent"),
            issuer: Some(issuer),
            resource: params.resource.clone(),
            max_age: params.max_age,
            acr_values,
            acr_essential,
            pushed: false,
            certificate_thumbprint: params.cnf_x5t_s256.clone(),
            certificate_bound: state.is_certificate_bound(&realm_name, &params.client_id),
        })
        .await
        .map_err(ApiError::from)?;

    let options = state
        .service
        .passkey_request_options(PasskeyRequestOptionsInput {
            realm_name,
            session_code: started.session.id.to_string(),
            username: None,
            rp_info: rp_info(&webapp_url)?,
            related_origin: Some(origin.as_str().to_string()),
        })
        .await
        .map_err(ApiError::from)?;

    Ok(Json(StartResponse {
        transaction: started.session.id.to_string(),
        public_key: serde_json::to_value(options.0.public_key)
            .map_err(|_| ApiError::InternalServerError("Invalid passkey options".into()))?,
    }))
}

pub async fn passkey_sign_in_finish(
    Path(realm_name): Path<String>,
    State(state): State<AppState>,
    WebappUrl(webapp_url): WebappUrl,
    headers: HeaderMap,
    Json(body): Json<FinishRequest>,
) -> Result<Json<FinishResponse>, ApiError> {
    // The challenge itself names the origin it accepts; this only keeps
    // every other origin off the route.
    request_origin(&headers, &state, &realm_name, None)?;

    let transaction = Uuid::parse_str(&body.transaction)
        .map_err(|_| ApiError::BadRequest("Unknown transaction".into()))?;

    let output = state
        .service
        .passkey_authenticate(PasskeyAuthenticateInput {
            realm_name,
            session_code: transaction.to_string(),
            webapp_base_url: webapp_url.clone(),
            rp_info: rp_info(&webapp_url)?,
            credential: body.credential,
            remember_me: false,
        })
        .await
        .map_err(ApiError::from)?;

    Ok(Json(if output.completed {
        FinishResponse::Redirect {
            url: output.login_url,
        }
    } else {
        FinishResponse::Browser
    }))
}

#[derive(Debug, Serialize)]
pub struct RelatedOrigins {
    pub origins: Vec<String>,
}

/// `/.well-known/webauthn`: the origins browsers may let use this relying
/// party's passkeys.
pub async fn related_origins(State(state): State<AppState>) -> Json<RelatedOrigins> {
    Json(RelatedOrigins {
        origins: state.passkey_sign_in.origins(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_answers_say_what_to_do_next() {
        assert_eq!(
            serde_json::to_value(FinishResponse::Redirect {
                url: "https://client.example/cb?code=c&state=s".into()
            })
            .unwrap(),
            serde_json::json!({"next": "redirect", "url": "https://client.example/cb?code=c&state=s"})
        );
        assert_eq!(
            serde_json::to_value(FinishResponse::Browser).unwrap(),
            serde_json::json!({"next": "browser"})
        );
    }

    #[test]
    fn reads_the_authorize_query_as_the_page_sends_it() {
        let body = serde_json::json!({
            "response_type": "code",
            "client_id": "portal",
            "redirect_uri": "https://client.example/cb",
            "max_age": "60",
            "claims": "{\"id_token\":{\"acr\":{\"essential\":true,\"value\":\"phr\"}}}",
            "code_challenge_method": "S256",
        });
        let request = authorization_request(body.as_object().unwrap().clone()).unwrap();
        assert_eq!(request.max_age, Some(60));
        assert_eq!(request.client_id, "portal");
        assert!(request.claims.unwrap().contains("phr"));

        let numeric = serde_json::json!({"response_type": "code", "client_id": "p", "redirect_uri": "x", "max_age": 60});
        assert_eq!(
            authorization_request(numeric.as_object().unwrap().clone())
                .unwrap()
                .max_age,
            Some(60)
        );

        for bad in [
            serde_json::json!({"response_type": "code", "client_id": "p", "redirect_uri": "x", "max_age": "soon"}),
            serde_json::json!({"response_type": "code", "client_id": "p", "redirect_uri": "x", "scope": ["openid"]}),
        ] {
            assert!(authorization_request(bad.as_object().unwrap().clone()).is_err());
        }
    }

    #[test]
    fn the_relying_party_stays_this_servers_own() {
        let info = rp_info("https://auth.example.com").unwrap();
        assert_eq!(info.rp_id, "auth.example.com");
        assert_eq!(info.allowed_origin, "https://auth.example.com");
    }
}
