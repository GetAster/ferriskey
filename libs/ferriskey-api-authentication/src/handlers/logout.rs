use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use axum_cookie::CookieManager;
use axum_extra::extract::cookie::{Cookie, SameSite};
use ferriskey_core::domain::authentication::{
    ports::{AccountSelectionService, AuthService},
    value_objects::{EndSessionInput, EndSessionOutput},
};
use ferriskey_core::domain::common::entities::app_errors::CoreError;
use serde::Deserialize;
use tracing::warn;
use validator::Validate;

use crate::device_cookie::DEVICE_COOKIE;
use crate::handlers::auth::root_scoped_base_url;
use crate::validators::LogoutRequestValidator;
use ferriskey_api_core::api_entities::api_error::ApiErrorResponse;
use ferriskey_api_core::sso_cookie::SSO_SESSION_COOKIE;
use ferriskey_api_core::url::FullUrl;
use ferriskey_api_core::{api_entities::api_error::ApiError, app_state::AppState};

const AUTH_SESSION_COOKIE: &str = "FERRISKEY_SESSION";
const IDENTITY_COOKIE: &str = "FERRISKEY_IDENTITY";

#[derive(Deserialize)]
pub struct LogoutForm {
    #[serde(flatten)]
    request: LogoutRequestValidator,
    confirmation: Option<String>,
}

fn confirmation_page(payload: &LogoutRequestValidator) -> Result<Response, ApiError> {
    // URL encoding preserves the RP's state through the browser's form
    // serialization and leaves only ampersands to escape in the attribute.
    let request = serde_urlencoded::to_string(payload)
        .map_err(|_| ApiError::InternalServerError("Could not encode the logout request".into()))?
        .replace('&', "&amp;");
    Ok(logout_page(
        "Sign out",
        &format!(
            r#"<h1>Sign out of this browser?</h1>
<p>Close this page to stay signed in.</p>
<form method="post" action="logout">
<input type="hidden" name="confirmation" value="{request}">
<button type="submit">Sign out</button>
</form>"#
        ),
    ))
}

fn logout_page(title: &str, body: &str) -> Response {
    let page = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title></head>
<body><main>{body}</main></body>
</html>"#
    );

    (
        [
            (header::CACHE_CONTROL, "no-store"),
            // Some browsers apply form-action to redirects after a form POST.
            // The form's action is fixed and its redirect is validated separately.
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            ),
            (header::REFERRER_POLICY, "same-origin"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        Html(page),
    )
        .into_response()
}

#[utoipa::path(
    post,
    path = "/protocol/openid-connect/logout",
    tag = "auth",
    summary = "Clear user session",
    description = "Clears Ferriskey browser session cookies used for SSO.",
    responses(
        (status = 204, description = "Session cookies cleared"),
        (status = 500, description = "Internal Server Error", body = ApiErrorResponse),
    )
)]
fn clear_session_cookies_headers(base_url: &str) -> Result<HeaderMap, ApiError> {
    let is_secure = base_url.starts_with("https://");
    let mut clear_session_cookie = Cookie::build((AUTH_SESSION_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .removal();

    let mut clear_identity_cookie = Cookie::build((IDENTITY_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .removal();

    if is_secure {
        clear_session_cookie = clear_session_cookie.secure(true);
        clear_identity_cookie = clear_identity_cookie.secure(true);
    }

    let clear_session_cookie_value = HeaderValue::from_str(&clear_session_cookie.to_string())
        .map_err(|_| ApiError::InternalServerError("Invalid cookie header".into()))?;
    let clear_identity_cookie_value = HeaderValue::from_str(&clear_identity_cookie.to_string())
        .map_err(|_| ApiError::InternalServerError("Invalid cookie header".into()))?;

    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, clear_session_cookie_value);
    headers.append(header::SET_COOKIE, clear_identity_cookie_value);
    headers.append(header::SET_COOKIE, crate::sso_cookie::clear(is_secure)?);

    Ok(headers)
}

async fn handle_logout_request(
    state: AppState,
    realm_name: String,
    base_url: String,
    cookie: CookieManager,
    payload: LogoutRequestValidator,
    confirmed: bool,
) -> Result<Response, ApiError> {
    payload.validate()?;

    let sso_cookie = cookie
        .get(SSO_SESSION_COOKIE)
        .map(|c| c.value().trim().to_string())
        .filter(|value| !value.is_empty());

    let device_token = cookie
        .get(DEVICE_COOKIE)
        .map(|c| c.value().trim().to_string())
        .filter(|value| !value.is_empty());

    let detach_realm = realm_name.clone();

    let expected_issuer = format!(
        "{}/realms/{}",
        root_scoped_base_url(&base_url, &state.args.server.root_path),
        realm_name
    );

    let has_sso_cookie = sso_cookie.is_some();
    let end_session = state
        .service
        .end_session(EndSessionInput {
            realm_name,
            expected_issuer,
            id_token_hint: payload.id_token_hint.clone(),
            post_logout_redirect_uri: payload.post_logout_redirect_uri.clone(),
            state: payload.state.clone(),
            client_id: payload.client_id.clone(),
            sso_cookie,
            confirmed,
        })
        .await?;

    let EndSessionOutput::Complete {
        redirect_uri,
        ended_session_id,
    } = end_session
    else {
        return confirmation_page(&payload);
    };

    if let (Some(session_id), Some(_)) = (ended_session_id, &device_token)
        && let Err(e) = state
            .service
            .detach_account(detach_realm, device_token, session_id)
            .await
        && !matches!(e, CoreError::DeviceSessionNotFound)
    {
        warn!(session_id = %session_id, error = %e, "Failed to detach the logged-out session from the device");
    }

    let mut response = match redirect_uri {
        Some(uri) if confirmed => Redirect::to(&uri).into_response(),
        Some(uri) => Redirect::temporary(&uri).into_response(),
        None if confirmed => logout_page("Signed out", "<h1>You’re signed out</h1>"),
        None => StatusCode::NO_CONTENT.into_response(),
    };
    // Keep cookies intact for an already-ended logout or a token-only request.
    // A cross-site POST may omit the browser's Lax SSO cookie.
    if confirmed || (has_sso_cookie && ended_session_id.is_some()) {
        response
            .headers_mut()
            .extend(clear_session_cookies_headers(&base_url)?);
    }
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/protocol/openid-connect/logout",
    tag = "auth",
    summary = "OIDC RP-Initiated Logout",
    description = "Ends the user's OP session. Supports id_token_hint, post_logout_redirect_uri, state, and client_id.",
    params(
      ("realm_name" = String, Path, description = "Realm name"),
      LogoutRequestValidator
    ),
    responses(
        (status = 200, description = "Browser logout confirmation", content_type = "text/html"),
        (status = 204, description = "Session cookies cleared"),
        (status = 307, description = "Redirect to post_logout_redirect_uri")
    )
)]
pub async fn logout_get(
    Path(realm_name): Path<String>,
    State(state): State<AppState>,
    FullUrl(_, base_url): FullUrl,
    cookie: CookieManager,
    Query(payload): Query<LogoutRequestValidator>,
) -> Result<impl IntoResponse, ApiError> {
    handle_logout_request(state, realm_name, base_url, cookie, payload, false).await
}

#[utoipa::path(
    post,
    path = "/protocol/openid-connect/logout",
    tag = "auth",
    summary = "OIDC RP-Initiated Logout",
    description = "Ends the user's OP session. Supports id_token_hint, post_logout_redirect_uri, state, and client_id.",
    request_body = LogoutRequestValidator,
    params(
      ("realm_name" = String, Path, description = "Realm name")
    ),
    responses(
        (status = 200, description = "Browser logout confirmation or completion", content_type = "text/html"),
        (status = 204, description = "Session cookies cleared"),
        (status = 303, description = "Redirect after browser confirmation"),
        (status = 307, description = "Redirect to post_logout_redirect_uri")
    )
)]
pub async fn logout_post(
    Path(realm_name): Path<String>,
    State(state): State<AppState>,
    FullUrl(_, base_url): FullUrl,
    headers: HeaderMap,
    cookie: CookieManager,
    Form(form): Form<LogoutForm>,
) -> Result<impl IntoResponse, ApiError> {
    let Some(confirmation) = form.confirmation else {
        return handle_logout_request(state, realm_name, base_url, cookie, form.request, false)
            .await;
    };

    // Only the same-origin confirmation page may submit a logout without a
    // matching hint. Ordinary RP-initiated POSTs may originate outside the OP.
    let origin = url::Url::parse(&base_url)
        .map_err(|_| ApiError::InternalServerError("Invalid logout origin".into()))?
        .origin()
        .ascii_serialization();
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if !origins.next().is_some_and(|value| value == origin.as_str()) || origins.next().is_some() {
        return Err(ApiError::Forbidden(
            "Logout confirmation requires the same origin".into(),
        ));
    }

    let payload = serde_urlencoded::from_str(&confirmation)
        .map_err(|_| ApiError::BadRequest("Invalid logout confirmation".into()))?;
    handle_logout_request(state, realm_name, base_url, cookie, payload, true).await
}
