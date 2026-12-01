mod common;
use axum::http::HeaderValue;
use common::{ClientSpec, app, authorize, rt};
use ferriskey_core::{PasswordHasherRepository, domain::crypto::HasherRepository};
use serde_json::{Value, json};
use uuid::Uuid;

/// Both tests rewrite the shared realm's settings and credentials.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
#[ignore = "requires PostgreSQL"]
fn optional_passkey_offer_is_transaction_only_and_cannot_skip_mandatory_actions() {
    let _serial = serial();
    let app = app();
    rt().block_on(async {
        let server = app.server();
        let client = app.client(ClientSpec::public()).await;
        sqlx::query("DELETE FROM credentials WHERE user_id IN (SELECT id FROM users WHERE realm_id=$1)")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        sqlx::query("UPDATE realm_settings SET passwordless_enabled=true, passkey_enabled=true, magic_link_enabled=true, user_registration_enabled=true WHERE realm_id=$1")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        // An email login offers enrollment; declining never changes the account.
        // Each round has its own verified account: links are created for an
        // existing account only, and one address gets one link a minute.
        for iteration in 0..3 {
            let user_id = Uuid::new_v4();
            let email = format!("offer-{user_id}@example.com");
            sqlx::query("INSERT INTO users (id, realm_id, username, firstname, lastname, email, email_verified, enabled) VALUES ($1,$2,$3,'O','F',$3,true,true)")
                .bind(user_id).bind(app.realm_id).bind(&email).execute(&app.pool).await.unwrap();
            let auth = authorize(&server, app, &client.client_id, &[]).await;
            let session = auth.cookie("FERRISKEY_SESSION");
            let sent = server.post(&app.path("/login-actions/send-magic-link"))
                .add_cookie(session.clone()).json(&json!({"email":email})).await;
            assert_eq!(sent.status_code(),200,"{}",sent.text());
            if iteration == 2 {
                sqlx::query("INSERT INTO user_required_actions (id,user_id,action) VALUES ($1,$2,'configure_passkey')")
                    .bind(Uuid::new_v4()).bind(user_id).execute(&app.pool).await.unwrap();
            }
            let token_id: Uuid = sqlx::query_scalar("SELECT token_id FROM magic_links WHERE user_id=$1")
                .bind(user_id).fetch_one(&app.pool).await.unwrap();
            let hash = PasswordHasherRepository::default().hash_magic_token("offer-test-secret").await.unwrap();
            sqlx::query("UPDATE magic_links SET token=$1 WHERE token_id=$2")
                .bind(hash.hash).bind(token_id).execute(&app.pool).await.unwrap();
            let offered = server.get(&app.path("/login-actions/verify-magic-link"))
                .add_cookie(session.clone()).add_query_param("token_id",token_id.to_string())
                .add_query_param("magic_token","offer-test-secret").await;
            assert_eq!(offered.status_code(),200,"{}",offered.text());
            assert_eq!(offered.json::<Value>()["status"],"RequiresActions");
            assert_eq!(offered.json::<Value>()["required_actions"], json!(["configure_passkey"]));
            let step = offered.cookie("FERRISKEY_LOGIN_ACTION");
            let cookie = HeaderValue::from_str(&format!("FERRISKEY_SESSION={}; FERRISKEY_LOGIN_ACTION={}",session.value(),step.value())).unwrap();
            for action in ["verify_email", "configure_otp", "update_password"] {
                let refused = server.post(&app.path("/login-actions/skip"))
                    .add_header("Cookie",cookie.clone()).json(&json!({"action":action})).await;
                assert_eq!(refused.status_code(),403,"{}",refused.text());
            }
            let skipped = server.post(&app.path("/login-actions/skip"))
                .add_header("Cookie",cookie.clone()).json(&json!({"action":"configure_passkey"})).await;
            if iteration == 2 {
                assert_eq!(skipped.status_code(),403,"a stored mandatory action cannot be skipped: {}",skipped.text());
                assert_eq!(skipped.json::<Value>()["reason"], "action_required");
            } else {
                assert_eq!(skipped.status_code(),200,"{}",skipped.text());
                assert!(skipped.json::<Value>()["url"].as_str().unwrap().contains("code="));
                assert!(skipped.cookies().iter().any(|c| c.name() == "FERRISKEY_SSO"));
                for endpoint in ["skip", "continue"] {
                    let replay = server.post(&app.path(&format!("/login-actions/{endpoint}")))
                        .add_header("Cookie",cookie.clone()).json(&json!({"action":"configure_passkey"})).await;
                    assert_eq!(replay.status_code(),401,"consumed step cannot issue another code: {}",replay.text());
                }
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM user_required_actions WHERE user_id=$1")
                    .bind(user_id).fetch_one(&app.pool).await.unwrap();
                assert_eq!(count,0,"an optional offer never becomes an account requirement");
            }
        }
    });
}

mod account_passkey {
    use super::*;
    use common::TestApp;
    use ferriskey_core::domain::credential::entities::CredentialData;
    use webauthn_rs::prelude::{
        AttestationFormat, COSEAlgorithm, COSEEC2Key, COSEKey, COSEKeyType,
        Credential as WebAuthnCredential, ECDSACurve, ParsedAttestation,
    };

    const SECRET: &str = "account-passkey-secret";

    async fn passwordless_realm(app: &TestApp) {
        sqlx::query(
            "DELETE FROM credentials WHERE user_id IN (SELECT id FROM users WHERE realm_id=$1)",
        )
        .bind(app.realm_id)
        .execute(&app.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE realm_settings SET passwordless_enabled=true, passkey_enabled=true, magic_link_enabled=true, user_registration_enabled=true WHERE realm_id=$1")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
    }

    /// A verified account, made directly: each scenario sends one email to
    /// its own address, under the per-recipient limit.
    async fn account(app: &TestApp) -> (Uuid, String) {
        let id = Uuid::new_v4();
        let email = format!("passkey-only-{id}@example.com");
        sqlx::query("INSERT INTO users (id, realm_id, username, firstname, lastname, email, email_verified, enabled) VALUES ($1,$2,$3,'P','K',$3,true,true)")
            .bind(id).bind(app.realm_id).bind(&email).execute(&app.pool).await.unwrap();
        (id, email)
    }

    /// A passkey row created `age_seconds` ago (negative: in the future).
    async fn passkey(app: &TestApp, user_id: Uuid, age_seconds: i64) {
        let cred_id = Uuid::new_v4().as_bytes().to_vec();
        let credential = WebAuthnCredential {
            cred_id: cred_id.clone().into(),
            cred: COSEKey {
                type_: COSEAlgorithm::ES256,
                key: COSEKeyType::EC_EC2(COSEEC2Key {
                    curve: ECDSACurve::SECP256R1,
                    x: [1u8; 32].to_vec().into(),
                    y: [2u8; 32].to_vec().into(),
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
        };
        let data = serde_json::to_value(CredentialData::WebAuthn {
            credential: Box::new(credential),
        })
        .unwrap();
        sqlx::query("INSERT INTO credentials (id, credential_type, user_id, secret_data, credential_data, webauthn_credential_id, created_at) VALUES ($1,'webauthn-public-key-credential',$2,'',$3::jsonb,$4, (now() AT TIME ZONE 'utc') - make_interval(secs => $5))")
            .bind(Uuid::new_v4()).bind(user_id).bind(data).bind(cred_id).bind(age_seconds as f64)
            .execute(&app.pool).await.unwrap();
    }

    async fn links_for(app: &TestApp, user_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM magic_links WHERE user_id=$1")
            .bind(user_id)
            .fetch_one(&app.pool)
            .await
            .unwrap()
    }

    /// Redeem the account's one link in the browser that asked for it.
    async fn redeem(
        app: &TestApp,
        server: &axum_test::TestServer,
        session: &str,
        user_id: Uuid,
    ) -> axum_test::TestResponse {
        redeem_in(app, server, session, user_id, None).await
    }

    /// As [`redeem`], from a browser holding the recognition cookie `browser`.
    async fn redeem_in(
        app: &TestApp,
        server: &axum_test::TestServer,
        session: &str,
        user_id: Uuid,
        browser: Option<&str>,
    ) -> axum_test::TestResponse {
        let token_id: Uuid =
            sqlx::query_scalar("SELECT token_id FROM magic_links WHERE user_id=$1")
                .bind(user_id)
                .fetch_one(&app.pool)
                .await
                .unwrap();
        let hash = PasswordHasherRepository::default()
            .hash_magic_token(SECRET)
            .await
            .unwrap();
        sqlx::query("UPDATE magic_links SET token=$1 WHERE token_id=$2")
            .bind(hash.hash)
            .bind(token_id)
            .execute(&app.pool)
            .await
            .unwrap();
        server
            .get(&app.path("/login-actions/verify-magic-link"))
            .add_header(
                "Cookie",
                HeaderValue::from_str(&match browser {
                    Some(browser) => {
                        format!("FERRISKEY_SESSION={session}; FERRISKEY_BROWSER={browser}")
                    }
                    None => format!("FERRISKEY_SESSION={session}"),
                })
                .unwrap(),
            )
            .add_query_param("token_id", token_id.to_string())
            .add_query_param("magic_token", SECRET)
            .await
    }

    #[test]
    #[ignore = "requires PostgreSQL"]
    fn an_account_with_a_passkey_signs_in_with_it_and_nothing_else() {
        let _serial = serial();
        let app = app();
        rt().block_on(async {
            let server = app.server();
            let client = app.client(ClientSpec::public()).await;
            passwordless_realm(app).await;

            // 1. A passkey registered earlier: a link request answers as for
            // anyone, but no link exists and the refusal is recorded.
            let (user, email) = account(app).await;
            passkey(app, user, 3600).await;
            let auth = authorize(&server, app, &client.client_id, &[]).await;
            let sent = server.post(&app.path("/login-actions/send-magic-link"))
                .add_cookie(auth.cookie("FERRISKEY_SESSION")).json(&json!({"email": email})).await;
            assert_eq!(sent.status_code(), 200, "{}", sent.text());
            assert_eq!(links_for(app, user).await, 0, "a passkey-only account is never sent a link");
            let refusals: i64 = sqlx::query_scalar("SELECT count(*) FROM security_events WHERE realm_id=$1 AND details->>'email_type'='passkey_required_refusal' AND details->>'user_id'=$2")
                .bind(app.realm_id).bind(user.to_string()).fetch_one(&app.pool).await.unwrap();
            assert_eq!(refusals, 1);

            // 2. A link issued before the passkey existed is refused when
            // redeemed: the requirement is checked at sign-in, not only at send.
            let (user, email) = account(app).await;
            let auth = authorize(&server, app, &client.client_id, &[]).await;
            let session = auth.cookie("FERRISKEY_SESSION");
            let sent = server.post(&app.path("/login-actions/send-magic-link"))
                .add_cookie(session.clone()).json(&json!({"email": email})).await;
            assert_eq!(sent.status_code(), 200, "{}", sent.text());
            assert_eq!(links_for(app, user).await, 1);
            passkey(app, user, 3600).await;
            let refused = redeem(app, &server, session.value(), user).await;
            assert_ne!(refused.status_code(), 200, "{}", refused.text());
            assert_eq!(refused.json::<Value>()["reason"], "passkey_authentication_required", "{}", refused.text());
            assert!(!refused.text().contains("code="), "{}", refused.text());

            // 3. An administrator's `passkey_required=false` restores the email link.
            let (user, email) = account(app).await;
            passkey(app, user, 3600).await;
            sqlx::query("INSERT INTO user_attributes (user_id, realm_id, key, value) VALUES ($1,$2,'passkey_required','false')")
                .bind(user).bind(app.realm_id).execute(&app.pool).await.unwrap();
            let auth = authorize(&server, app, &client.client_id, &[]).await;
            let session = auth.cookie("FERRISKEY_SESSION");
            let sent = server.post(&app.path("/login-actions/send-magic-link"))
                .add_cookie(session.clone()).json(&json!({"email": email})).await;
            assert_eq!(sent.status_code(), 200, "{}", sent.text());
            assert_eq!(links_for(app, user).await, 1);
            let signed_in = redeem(app, &server, session.value(), user).await;
            assert_eq!(signed_in.status_code(), 200, "{}", signed_in.text());
            assert!(signed_in.json::<Value>()["url"].as_str().is_some_and(|u| u.contains("code=")), "{}", signed_in.text());

            // 4. A passkey created after this sign-in began (the offer after an
            // email link creates one) does not bind the sign-in that created
            // it: the mirror of 2, with the passkey younger than the transaction.
            let (user, email) = account(app).await;
            let auth = authorize(&server, app, &client.client_id, &[]).await;
            let session = auth.cookie("FERRISKEY_SESSION");
            let sent = server.post(&app.path("/login-actions/send-magic-link"))
                .add_cookie(session.clone()).json(&json!({"email": email})).await;
            assert_eq!(sent.status_code(), 200, "{}", sent.text());
            assert_eq!(links_for(app, user).await, 1);
            let session_id: Uuid = session.value().parse().unwrap();
            sqlx::query("UPDATE auth_sessions SET created_at = created_at - interval '120 seconds' WHERE id=$1")
                .bind(session_id).execute(&app.pool).await.unwrap();
            passkey(app, user, 60).await;
            let signed_in = redeem(app, &server, session.value(), user).await;
            assert_eq!(signed_in.status_code(), 200, "{}", signed_in.text());
            assert!(signed_in.json::<Value>()["url"].as_str().is_some_and(|u| u.contains("code=")), "{}", signed_in.text());
        });
    }

    /// Sign in with an email link once, from `browser` (a new one when `None`),
    /// and return the browser's recognition cookie from the answer.
    async fn sign_in_with_link(
        app: &TestApp,
        server: &axum_test::TestServer,
        client_id: &str,
        user: Uuid,
        email: &str,
        browser: Option<&str>,
    ) -> String {
        let auth = authorize(server, app, client_id, &[]).await;
        let session = auth.cookie("FERRISKEY_SESSION");
        // The email limits allow one link a minute per address, so the link
        // is written as sending would write it; `redeem_in` sets its secret.
        sqlx::query("INSERT INTO magic_links (id, user_id, realm_id, token_id, token, expires_at, auth_session_code, email) VALUES ($1,$2,$3,$4,$5, now() AT TIME ZONE 'utc' + interval '10 minutes', $6, $7)")
            .bind(Uuid::now_v7()).bind(user).bind(app.realm_id).bind(Uuid::now_v7())
            .bind(Uuid::new_v4().to_string()).bind(session.value().parse::<Uuid>().unwrap()).bind(email)
            .execute(&app.pool).await.unwrap();
        let signed_in = redeem_in(app, server, session.value(), user, browser).await;
        assert_eq!(signed_in.status_code(), 200, "{}", signed_in.text());
        let header = signed_in
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("FERRISKEY_BROWSER="))
            .expect("every redemption renews the browser cookie")
            .to_string();
        assert!(
            header.contains("HttpOnly") && header.contains("Max-Age=34560000"),
            "{header}"
        );
        let value = header["FERRISKEY_BROWSER=".len()..]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        if let Some(browser) = browser.filter(|b| b.len() == 43) {
            assert_eq!(value, browser, "a browser keeps a value the server drew");
        }
        value
    }

    async fn recommendations(app: &TestApp, user: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM security_events WHERE realm_id=$1 AND details->>'email_type'='passkey_recommendation' AND details->>'user_id'=$2")
            .bind(app.realm_id).bind(user.to_string()).fetch_one(&app.pool).await.unwrap()
    }

    async fn browsers(app: &TestApp, user: Uuid) -> Vec<Vec<u8>> {
        sqlx::query_scalar(
            "SELECT browser_hash FROM email_link_browsers WHERE user_id=$1 ORDER BY first_seen",
        )
        .bind(user)
        .fetch_all(&app.pool)
        .await
        .unwrap()
    }

    async fn sha256(app: &TestApp, value: &str) -> Vec<u8> {
        sqlx::query_scalar("SELECT sha256(convert_to($1, 'UTF8'))")
            .bind(value)
            .fetch_one(&app.pool)
            .await
            .unwrap()
    }

    #[test]
    #[ignore = "requires PostgreSQL"]
    fn a_waived_account_is_told_once_for_each_new_browser() {
        let _serial = serial();
        let app = app();
        rt().block_on(async {
            let server = app.server();
            let client = app.client(ClientSpec::public()).await;
            passwordless_realm(app).await;

            let (user, email) = account(app).await;
            passkey(app, user, 3600).await;
            sqlx::query("INSERT INTO user_attributes (user_id, realm_id, key, value) VALUES ($1,$2,'passkey_required','false')")
                .bind(user).bind(app.realm_id).execute(&app.pool).await.unwrap();

            // A browser with no cookie is new: one recommendation, one record,
            // stored as a hash of the cookie and never the value.
            let first = sign_in_with_link(app, &server, &client.client_id, user, &email, None).await;
            assert_eq!(first.len(), 43);
            assert_eq!(recommendations(app, user).await, 1);
            assert_eq!(browsers(app, user).await, vec![sha256(app, &first).await]);

            // The same browser again: recognised, nothing sent.
            sign_in_with_link(app, &server, &client.client_id, user, &email, Some(&first)).await;
            assert_eq!(recommendations(app, user).await, 1, "a known browser is not told again");
            assert_eq!(browsers(app, user).await.len(), 1);

            // A value the server could not have drawn is replaced, not stored.
            let forged = sign_in_with_link(app, &server, &client.client_id, user, &email, Some("not-ours")).await;
            assert_ne!(forged, "not-ours");
            assert_eq!(recommendations(app, user).await, 2);
            assert_eq!(browsers(app, user).await.len(), 2);

            // An account without a passkey is remembered but never told:
            // there is nothing to recommend.
            let (plain, plain_email) = account(app).await;
            sign_in_with_link(app, &server, &client.client_id, plain, &plain_email, None).await;
            assert_eq!(browsers(app, plain).await.len(), 1);
            assert_eq!(recommendations(app, plain).await, 0);
        });
    }
}

/// A client signing in with a passkey on its own web origin.
mod passkey_sign_in {
    use super::*;
    use axum::http::Method;
    use axum_test::TestServer;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use common::{CALLBACK, TestApp, query_param};
    use ferriskey_api::application::http::server::{app_state::AppState, http_server::router};
    use ferriskey_api_core::args::{Args, ServerArgs};
    use ferriskey_core::domain::credential::entities::CredentialData;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use webauthn_rs::prelude::{
        AttestationFormat, COSEAlgorithm, COSEEC2Key, COSEKey, COSEKeyType,
        Credential as WebAuthnCredential, ECDSACurve, ParsedAttestation,
    };

    const DESKTOP: &str = "https://desktop.example";
    const VIEWER_ADDRESS: &str = "203.0.113.50";
    const RP_ID: &str = "localhost";
    const PHR: &str = r#"{"id_token":{"acr":{"essential":true,"value":"phr"}}}"#;

    fn server_trusting(app: &TestApp, client_id: &str) -> TestServer {
        let args = Args {
            server: ServerArgs {
                passkey_sign_in_clients: vec![format!("{}/{client_id}={DESKTOP}", app.realm)],
                trust_forwarded_for: true,
                ..ServerArgs::default()
            },
            ..Args::default()
        };
        let state = AppState::new(Arc::new(args), app.service.clone());
        TestServer::new(router(state).expect("build router")).expect("create test server")
    }

    /// A verified account holding one passkey whose private key the test keeps.
    async fn account_with_passkey(app: &TestApp) -> (Uuid, Vec<u8>, SigningKey) {
        let user = Uuid::new_v4();
        let email = format!("portal-passkey-{user}@example.com");
        sqlx::query("INSERT INTO users (id, realm_id, username, firstname, lastname, email, email_verified, enabled) VALUES ($1,$2,$3,'P','K',$3,true,true)")
            .bind(user).bind(app.realm_id).bind(&email).execute(&app.pool).await.unwrap();
        let key = SigningKey::from_slice(&[0x24; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let cred_id = Uuid::new_v4().as_bytes().to_vec();
        let credential = WebAuthnCredential {
            cred_id: cred_id.clone().into(),
            cred: COSEKey {
                type_: COSEAlgorithm::ES256,
                key: COSEKeyType::EC_EC2(COSEEC2Key {
                    curve: ECDSACurve::SECP256R1,
                    x: point.x().unwrap().to_vec().into(),
                    y: point.y().unwrap().to_vec().into(),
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
        };
        let data = serde_json::to_value(CredentialData::WebAuthn {
            credential: Box::new(credential),
        })
        .unwrap();
        sqlx::query("INSERT INTO credentials (id, credential_type, user_id, secret_data, credential_data, webauthn_credential_id) VALUES ($1,'webauthn-public-key-credential',$2,'',$3::jsonb,$4)")
            .bind(Uuid::new_v4()).bind(user).bind(data).bind(&cred_id)
            .execute(&app.pool).await.unwrap();
        (user, cred_id, key)
    }

    /// What the browser returns from `navigator.credentials.get` on `origin`.
    fn assertion(
        origin: &str,
        challenge: &str,
        cred_id: &[u8],
        key: &SigningKey,
        user: Uuid,
    ) -> Value {
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();
        let mut authenticator_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        authenticator_data.push(0x05); // user present, user verified
        authenticator_data.extend_from_slice(&1u32.to_be_bytes());
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature: Signature = key.sign(&signed);
        json!({
            "id": URL_SAFE_NO_PAD.encode(cred_id),
            "rawId": URL_SAFE_NO_PAD.encode(cred_id),
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&authenticator_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": URL_SAFE_NO_PAD.encode(user.as_bytes()),
            },
            "type": "public-key",
        })
    }

    fn authorization_request(client_id: &str) -> Value {
        json!({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CALLBACK,
            "scope": "openid",
            "state": "portal-state",
            "nonce": "portal-nonce",
            "claims": PHR,
            "max_age": "300",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
        })
    }

    async fn start(
        server: &TestServer,
        app: &TestApp,
        origin: &str,
        body: &Value,
    ) -> axum_test::TestResponse {
        server
            .post(&app.path("/passkey-sign-in/start"))
            .add_header("origin", origin)
            .json(body)
            .await
    }

    async fn finish(
        server: &TestServer,
        app: &TestApp,
        origin: &str,
        body: &Value,
    ) -> axum_test::TestResponse {
        server
            .post(&app.path("/passkey-sign-in/finish"))
            .add_header("origin", origin)
            .add_header("x-forwarded-for", VIEWER_ADDRESS)
            .json(body)
            .await
    }

    fn allowed_origin(response: &axum_test::TestResponse) -> Option<String> {
        response
            .maybe_header("access-control-allow-origin")
            .map(|v| v.to_str().unwrap().to_string())
    }

    fn token_payload(token: &str) -> Value {
        serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    #[ignore = "requires PostgreSQL"]
    fn a_trusted_origin_signs_its_client_in_with_a_passkey_and_nothing_else_widens() {
        let _serial = serial();
        let app = app();
        rt().block_on(async {
            sqlx::query("UPDATE realm_settings SET passkey_enabled=true WHERE realm_id=$1")
                .bind(app.realm_id)
                .execute(&app.pool)
                .await
                .unwrap();
            let client = app.client(ClientSpec::confidential()).await;
            let other = app.client(ClientSpec::public()).await;
            let server = server_trusting(app, &client.client_id);
            let (user, cred_id, key) = account_with_passkey(app).await;

            // Browsers learn which origins may use this relying party's passkeys.
            let well_known = server.get("/.well-known/webauthn").await;
            assert_eq!(well_known.status_code(), 200);
            assert_eq!(well_known.json::<Value>(), json!({"origins": [DESKTOP]}));

            // Cross-origin access is opened on the two routes only, for that origin only.
            for (path, origin, allowed) in [
                (app.path("/passkey-sign-in/start"), DESKTOP, true),
                (app.path("/passkey-sign-in/finish"), DESKTOP, true),
                (
                    app.path("/passkey-sign-in/start"),
                    "https://other.example",
                    false,
                ),
                (app.oidc("token"), DESKTOP, false),
                (app.oidc("userinfo"), DESKTOP, false),
                (
                    app.path("/login-actions/passkey-authenticate"),
                    DESKTOP,
                    false,
                ),
            ] {
                let preflight = server
                    .method(Method::OPTIONS, &path)
                    .add_header("origin", origin)
                    .add_header("access-control-request-method", "POST")
                    .add_header("access-control-request-headers", "content-type")
                    .await;
                assert_eq!(
                    allowed_origin(&preflight).as_deref() == Some(origin),
                    allowed,
                    "{path} from {origin}"
                );
            }

            // start accepts only the configured client, from its own origin.
            let foreign_origin = start(
                &server,
                app,
                "https://other.example",
                &authorization_request(&client.client_id),
            )
            .await;
            assert_eq!(
                foreign_origin.status_code(),
                403,
                "{}",
                foreign_origin.text()
            );
            let no_origin = server
                .post(&app.path("/passkey-sign-in/start"))
                .json(&authorization_request(&client.client_id))
                .await;
            assert_eq!(no_origin.status_code(), 403, "{}", no_origin.text());
            let other_client = start(
                &server,
                app,
                DESKTOP,
                &authorization_request(&other.client_id),
            )
            .await;
            assert_eq!(other_client.status_code(), 403, "{}", other_client.text());
            let mut silent = authorization_request(&client.client_id);
            silent["prompt"] = json!("none");
            assert_eq!(
                start(&server, app, DESKTOP, &silent).await.status_code(),
                400
            );

            // An assertion made on any other origin is refused.
            let started = start(
                &server,
                app,
                DESKTOP,
                &authorization_request(&client.client_id),
            )
            .await;
            assert_eq!(started.status_code(), 200, "{}", started.text());
            assert!(
                started.maybe_header("set-cookie").is_none(),
                "start sets no cookie"
            );
            let started = started.json::<Value>();
            let public_key = &started["publicKey"];
            assert_eq!(public_key["rpId"], RP_ID);
            assert_eq!(public_key["userVerification"], "required");
            assert!(
                started["publicKey"]
                    .get("mediation")
                    .or(started.get("mediation"))
                    .is_none(),
                "a click shows the modal prompt"
            );
            let challenge = public_key["challenge"].as_str().unwrap();
            let passkey_failures = || async {
                sqlx::query_as::<_, (Option<String>, Value)>(
                    "SELECT ip_address, details FROM security_events WHERE realm_id=$1 AND event_type='login_failure' AND details->>'method'='passkey' ORDER BY created_at",
                )
                .bind(app.realm_id)
                .fetch_all(&app.pool)
                .await
                .unwrap()
            };
            let before = passkey_failures().await.len();
            let forged = finish(&server, app, DESKTOP, &json!({
                "transaction": started["transaction"],
                "credential": assertion("https://other.example", challenge, &cred_id, &key, user),
            })).await;
            assert!(forged.status_code().is_client_error(), "{}", forged.text());
            // The refused answer is in the audit log, with the viewer's address.
            let recorded = passkey_failures().await;
            assert_eq!(recorded.len(), before + 1, "{recorded:?}");
            let (address, details) = recorded.last().unwrap();
            assert_eq!(address.as_deref(), Some(VIEWER_ADDRESS));
            assert!(details["reason"].as_str().unwrap().starts_with("webauthn_"), "{details}");

            // The trusted origin's assertion completes the sign-in.
            let started = start(
                &server,
                app,
                DESKTOP,
                &authorization_request(&client.client_id),
            )
            .await
            .json::<Value>();
            let challenge = started["publicKey"]["challenge"].as_str().unwrap();
            let body = json!({
                "transaction": started["transaction"],
                "credential": assertion(DESKTOP, challenge, &cred_id, &key, user),
            });
            let finished = finish(&server, app, DESKTOP, &body).await;
            assert_eq!(finished.status_code(), 200, "{}", finished.text());
            assert_eq!(allowed_origin(&finished).as_deref(), Some(DESKTOP));
            assert!(
                finished.maybe_header("set-cookie").is_none(),
                "finish sets no cookie"
            );
            let finished = finished.json::<Value>();
            assert_eq!(finished["next"], "redirect", "{finished}");
            let url = finished["url"].as_str().unwrap();
            assert!(url.starts_with(CALLBACK), "{url}");
            assert_eq!(query_param(url, "state").as_deref(), Some("portal-state"));
            let code = query_param(url, "code").expect("authorization code");

            // The same assertion cannot be used twice.
            let replay = finish(&server, app, DESKTOP, &body).await;
            assert!(replay.status_code().is_client_error(), "{}", replay.text());

            // The client redeems the code as from any other sign-in.
            let token = server
                .post(&app.oidc("token"))
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", client.client_id.as_str()),
                    ("client_secret", client.secret.as_deref().unwrap()),
                    ("code", code.as_str()),
                    ("redirect_uri", CALLBACK),
                    (
                        "code_verifier",
                        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    ),
                ])
                .await;
            assert_eq!(token.status_code(), 200, "{}", token.text());
            let claims = token_payload(token.json::<Value>()["id_token"].as_str().unwrap());
            assert_eq!(claims["sub"], user.to_string());
            assert_eq!(claims["acr"], "phr");
            assert_eq!(claims["aster_auth"]["uv"], true, "{claims}");
            assert_eq!(claims["nonce"], "portal-nonce");
            assert!(claims["auth_time"].as_i64().is_some());
        });
    }

    #[test]
    #[ignore = "requires PostgreSQL"]
    fn without_the_setting_the_routes_refuse_every_origin() {
        let _serial = serial();
        let app = app();
        rt().block_on(async {
            let client = app.client(ClientSpec::confidential()).await;
            let server = app.server();
            assert_eq!(
                server.get("/.well-known/webauthn").await.json::<Value>(),
                json!({"origins": []})
            );
            let started = start(
                &server,
                app,
                DESKTOP,
                &authorization_request(&client.client_id),
            )
            .await;
            assert_eq!(started.status_code(), 403, "{}", started.text());
            let preflight = server
                .method(Method::OPTIONS, &app.path("/passkey-sign-in/start"))
                .add_header("origin", DESKTOP)
                .add_header("access-control-request-method", "POST")
                .await;
            assert!(allowed_origin(&preflight).is_none());
        });
    }
}
