mod common;

use common::{ClientSpec, TestApp, app, decode_unverified, rt};
use serde_json::{Value, json};

const ALLOWED: &str = "https://api.example";
const OTHER: &str = "https://other.example";

async fn token(
    server: &axum_test::TestServer,
    app: &TestApp,
    form: &[(&str, &str)],
) -> axum_test::TestResponse {
    server.post(&app.oidc("token")).form(form).await
}

async fn sessions_of(app: &TestApp, user_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE user_id = $1::uuid")
        .bind(user_id)
        .fetch_one(&app.pool)
        .await
        .expect("count the sessions of the user")
}

fn audience(body: &Value) -> Value {
    decode_unverified(body["access_token"].as_str().expect("access_token"))["aud"].clone()
}

#[test]
#[ignore = "requires PostgreSQL — run: cargo test -p ferriskey-api --test token_resource_direct_grants_test -- --ignored"]
fn the_client_credentials_grant_honours_the_resource_parameter() {
    let app = app();
    rt().block_on(async {
        let server = app.server();
        app.set_allowed_resources(&[ALLOWED]).await;
        let client = app
            .client(ClientSpec::confidential().with_service_account())
            .await;
        app.bind_service_account(&server, &client).await;
        let secret = client.secret.clone().expect("secret");
        let base = [
            ("grant_type", "client_credentials"),
            ("client_id", client.client_id.as_str()),
            ("client_secret", secret.as_str()),
        ];

        let mut allowed = base.to_vec();
        allowed.push(("resource", ALLOWED));
        let granted = token(&server, app, &allowed).await;
        assert_eq!(granted.status_code(), 200, "{}", granted.text());
        assert_eq!(audience(&granted.json()), json!([ALLOWED]));

        let mut refused = base.to_vec();
        refused.push(("resource", OTHER));
        let refused = token(&server, app, &refused).await;
        assert_eq!(refused.status_code(), 400, "{}", refused.text());
        assert_eq!(refused.json::<Value>()["error"], "invalid_target");
    });
}

#[test]
#[ignore = "requires PostgreSQL — run: cargo test -p ferriskey-api --test token_resource_direct_grants_test -- --ignored"]
fn the_password_grant_honours_the_resource_parameter() {
    let app = app();
    rt().block_on(async {
        let server = app.server();
        app.set_allowed_resources(&[ALLOWED]).await;
        let client = app.client(ClientSpec::public().with_direct_access()).await;
        let user = app.user(&server, "Correct-horse-battery-7").await;
        let base = [
            ("grant_type", "password"),
            ("client_id", client.client_id.as_str()),
            ("username", user.username.as_str()),
            ("password", user.password.as_str()),
        ];

        let mut refused = base.to_vec();
        refused.push(("resource", OTHER));
        let refused = token(&server, app, &refused).await;
        assert_eq!(refused.status_code(), 400, "{}", refused.text());
        assert_eq!(refused.json::<Value>()["error"], "invalid_target");
        assert_eq!(
            sessions_of(app, &user.id).await,
            0,
            "a grant refused on its resource must not open a session"
        );

        let mut allowed = base.to_vec();
        allowed.push(("resource", ALLOWED));
        let granted = token(&server, app, &allowed).await;
        assert_eq!(granted.status_code(), 200, "{}", granted.text());
        assert_eq!(audience(&granted.json()), json!([ALLOWED]));
        assert_eq!(sessions_of(app, &user.id).await, 1);
    });
}

mod certificate_bound {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use common::{CALLBACK, query_param};
    use ferriskey_api::application::http::server::{app_state::AppState, http_server::router};
    use ferriskey_api_core::args::{Args, ServerArgs};
    use std::sync::Arc;

    const PASSWORD: &str = "Cert-Bound-Passw0rd!";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn thumbprint(byte: u8) -> String {
        URL_SAFE_NO_PAD.encode([byte; 32])
    }

    fn server_binding(app: &TestApp, client_id: &str) -> axum_test::TestServer {
        let args = Args {
            server: ServerArgs {
                certificate_bound_clients: vec![format!("{}/{client_id}", app.realm)],
                ..ServerArgs::default()
            },
            ..Args::default()
        };
        let state = AppState::new(Arc::new(args), app.service.clone());
        axum_test::TestServer::new(router(state).expect("router")).expect("server")
    }

    async fn authorize(
        server: &axum_test::TestServer,
        app: &TestApp,
        client_id: &str,
        extra: &[(&str, &str)],
    ) -> axum_test::TestResponse {
        let mut request = server
            .get(&app.oidc("auth"))
            .add_query_param("response_type", "code")
            .add_query_param("client_id", client_id)
            .add_query_param("redirect_uri", CALLBACK)
            .add_query_param("scope", "openid")
            .add_query_param("code_challenge", CHALLENGE)
            .add_query_param("code_challenge_method", "S256");
        for (key, value) in extra {
            request = request.add_query_param(key, value);
        }
        request.await
    }

    /// Signs in through `server` and returns the authorization code.
    async fn code_for(
        server: &axum_test::TestServer,
        app: &TestApp,
        client_id: &str,
        username: &str,
        extra: &[(&str, &str)],
    ) -> String {
        let authorized = authorize(server, app, client_id, extra).await;
        assert_eq!(
            authorized.status_code(),
            302,
            "authorize: {}",
            authorized.text()
        );
        let signed_in = server
            .post(&app.path("/login-actions/authenticate"))
            .add_cookie(authorized.cookie("FERRISKEY_SESSION"))
            .add_query_param("client_id", client_id)
            .json(&json!({ "username": username, "password": PASSWORD }))
            .await;
        assert_eq!(
            signed_in.status_code(),
            200,
            "authenticate: {}",
            signed_in.text()
        );
        let url = signed_in.json::<Value>()["url"]
            .as_str()
            .expect("url")
            .to_string();
        query_param(&url, "code").expect("code")
    }

    async fn exchange(
        server: &axum_test::TestServer,
        app: &TestApp,
        client_id: &str,
        code: &str,
        extra: &[(&str, &str)],
    ) -> axum_test::TestResponse {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", CALLBACK),
            ("code_verifier", VERIFIER),
        ];
        form.extend_from_slice(extra);
        token(server, app, &form).await
    }

    fn header(jwt: &str) -> Value {
        let part = jwt.split('.').next().expect("header");
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64")).expect("json")
    }

    /// A pushed request carries no `cnf_x5t_s256`, so `/auth` could never
    /// complete it for a listed client: the push itself is refused.
    #[test]
    #[ignore = "requires PostgreSQL"]
    fn a_listed_client_cannot_push_an_authorization_request() {
        let app = app();
        rt().block_on(async {
            app.set_allowed_resources(&[ALLOWED]).await;
            let bound = app.client(ClientSpec::public()).await;
            let ordinary = app.client(ClientSpec::public()).await;
            let server = server_binding(app, &bound.client_id);
            let push = |client_id: String| {
                let server = &server;
                async move {
                    server
                        .post(&app.oidc("ext/par/request"))
                        .form(&[
                            ("client_id", client_id.as_str()),
                            ("response_type", "code"),
                            ("redirect_uri", CALLBACK),
                            ("scope", "openid"),
                            ("code_challenge", CHALLENGE),
                            ("code_challenge_method", "S256"),
                            ("resource", ALLOWED),
                        ])
                        .await
                }
            };

            let refused = push(bound.client_id.clone()).await;
            assert!(
                refused.status_code().is_client_error(),
                "{}",
                refused.text()
            );
            assert_eq!(refused.json::<Value>()["error"], "unauthorized_client");
            let stored: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pushed_authorization_requests WHERE client_id = $1",
            )
            .bind(bound.id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
            assert_eq!(stored, 0, "no request_uri is stored for a refused push");

            let accepted = push(ordinary.client_id.clone()).await;
            assert_eq!(accepted.status_code(), 201, "{}", accepted.text());
        });
    }

    #[test]
    #[ignore = "requires PostgreSQL"]
    fn a_listed_client_gets_a_short_access_token_bound_to_the_certificate_it_named() {
        let app = app();
        rt().block_on(async {
            let plain = app.server();
            app.set_allowed_resources(&[ALLOWED, OTHER]).await;
            let bound = app.client(ClientSpec::public().with_direct_access()).await;
            let ordinary = app.client(ClientSpec::public().with_direct_access()).await;
            sqlx::query("UPDATE clients SET access_token_lifetime_secs = 3600 WHERE id = $1")
                .bind(bound.id)
                .execute(&app.pool)
                .await
                .unwrap();
            let user = app.user(&plain, PASSWORD).await;
            let server = server_binding(app, &bound.client_id);
            let cert = thumbprint(0xfb);

            // The binding and the resource are required at authorize, and
            // must be well formed; nobody else may ask for a binding.
            for (name, client, extra) in [
                (
                    "no thumbprint",
                    &bound.client_id,
                    vec![("resource", ALLOWED)],
                ),
                (
                    "no resource",
                    &bound.client_id,
                    vec![("cnf_x5t_s256", cert.as_str())],
                ),
                (
                    "a malformed thumbprint",
                    &bound.client_id,
                    vec![("resource", ALLOWED), ("cnf_x5t_s256", "not-a-thumbprint")],
                ),
                (
                    "an unlisted client",
                    &ordinary.client_id,
                    vec![("resource", ALLOWED), ("cnf_x5t_s256", cert.as_str())],
                ),
            ] {
                let refused = authorize(&server, app, client, &extra).await;
                let location = refused
                    .maybe_header("location")
                    .map(|l| l.to_str().unwrap().to_string())
                    .unwrap_or_default();
                assert!(
                    refused.status_code() != 302 || location.contains("error="),
                    "{name}: {} {location}",
                    refused.status_code()
                );
            }

            // The bound token: at+jwt, cnf.x5t#S256, the exact resource,
            // five minutes at most, and no refresh token.
            let bind = [("resource", ALLOWED), ("cnf_x5t_s256", cert.as_str())];
            let code = code_for(&server, app, &bound.client_id, &user.username, &bind).await;
            let issued = exchange(&server, app, &bound.client_id, &code, &[]).await;
            assert_eq!(issued.status_code(), 200, "{}", issued.text());
            let body: Value = issued.json();
            let access = body["access_token"].as_str().unwrap();
            assert_eq!(header(access)["typ"], "at+jwt");
            let claims = decode_unverified(access);
            assert_eq!(claims["cnf"], json!({ "x5t#S256": cert }));
            assert_eq!(claims["aud"], json!([ALLOWED]));
            assert!(
                claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() <= 300,
                "{claims}"
            );
            assert!(body["expires_in"].as_u64().unwrap() <= 300, "{body}");
            assert!(body.get("refresh_token").is_none(), "{body}");
            let stored: i64 =
                sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE client_id = $1")
                    .bind(&bound.client_id)
                    .fetch_one(&app.pool)
                    .await
                    .unwrap();
            assert_eq!(
                stored, 0,
                "no refresh token is stored for a certificate-bound client"
            );
            assert!(body["id_token"].is_string());
            assert_ne!(header(body["id_token"].as_str().unwrap())["typ"], "at+jwt");

            // The exchange cannot change the resource it was given.
            let code = code_for(&server, app, &bound.client_id, &user.username, &bind).await;
            let moved = exchange(
                &server,
                app,
                &bound.client_id,
                &code,
                &[("resource", OTHER)],
            )
            .await;
            assert!(!moved.status_code().is_success(), "{}", moved.text());

            // No grant but the code may mint this client a token.
            let password = token(
                &server,
                app,
                &[
                    ("grant_type", "password"),
                    ("client_id", &bound.client_id),
                    ("username", &user.username),
                    ("password", PASSWORD),
                ],
            )
            .await;
            assert!(!password.status_code().is_success(), "{}", password.text());
            assert!(
                password.text().contains("unauthorized_client"),
                "{}",
                password.text()
            );

            // A code issued before the client was listed carries no binding, so
            // the listed client may not redeem it.
            let unbound = code_for(
                &plain,
                app,
                &bound.client_id,
                &user.username,
                &[("resource", ALLOWED)],
            )
            .await;
            let refused = exchange(&server, app, &bound.client_id, &unbound, &[]).await;
            assert!(!refused.status_code().is_success(), "{}", refused.text());

            // A binding promised at authorize is kept even where the client
            // is not listed any more.
            let promised = code_for(&server, app, &bound.client_id, &user.username, &bind).await;
            let kept = exchange(&plain, app, &bound.client_id, &promised, &[]).await;
            assert_eq!(kept.status_code(), 200, "{}", kept.text());
            assert_eq!(
                decode_unverified(kept.json::<Value>()["access_token"].as_str().unwrap())["cnf"],
                json!({ "x5t#S256": cert })
            );
            assert!(kept.json::<Value>().get("refresh_token").is_none());

            // Every other client is untouched.
            let code = code_for(
                &server,
                app,
                &ordinary.client_id,
                &user.username,
                &[("resource", ALLOWED)],
            )
            .await;
            let normal = exchange(&server, app, &ordinary.client_id, &code, &[]).await;
            assert_eq!(normal.status_code(), 200, "{}", normal.text());
            let body: Value = normal.json();
            assert!(body["refresh_token"].is_string());
            assert_ne!(
                header(body["access_token"].as_str().unwrap())["typ"],
                "at+jwt"
            );
            assert!(
                decode_unverified(body["access_token"].as_str().unwrap())
                    .get("cnf")
                    .is_none()
            );
        });
    }
}
