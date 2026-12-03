mod common;

use axum_test::TestServer;
use common::{TestApp, app, password_grant, rt};
use serde_json::Value;

const PASSWORD: &str = "Str0ng!P@ssword#2024";

fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token)
        .expect("jwt header")
        .kid
        .expect("kid in header")
}

async fn published_kids(server: &TestServer, app: &TestApp) -> Vec<String> {
    let jwks: Value = server.get(&app.oidc("certs")).await.json();
    jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .map(|key| key["kid"].as_str().expect("kid").to_string())
        .collect()
}

async fn security_events(app: &TestApp, event_type: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE realm_id = $1 AND event_type = $2",
    )
    .bind(app.realm_id)
    .bind(event_type)
    .fetch_one(&app.pool)
    .await
    .expect("count security events")
}

/// The fleet's key publisher discovers keys through the JWKS, so a key must be
/// published before anything is signed with it: stage, let verifiers fetch it,
/// then rotate it in.
#[test]
#[ignore = "requires PostgreSQL — run: cargo test -p ferriskey-api --test signing_key_staging_test -- --ignored"]
fn a_staged_key_is_published_first_and_signs_only_after_the_rotation() {
    let app = app();
    rt().block_on(async {
        let server = app.server();
        let admin_token = app.admin_token(&server).await;
        let first_kid = kid_of(&admin_token);

        let user = app.user(&server, PASSWORD).await;
        let user_token = password_grant(
            &server,
            app,
            common::ADMIN_CLIENT_ID,
            None,
            &user.username,
            PASSWORD,
        )
        .await
        .json::<Value>()["access_token"]
            .as_str()
            .expect("user access token")
            .to_string();
        let refused = server
            .post(&app.path("/keys/next"))
            .authorization_bearer(&user_token)
            .await;
        assert_eq!(refused.status_code(), 403, "{}", refused.text());

        let staged = server
            .post(&app.path("/keys/next"))
            .authorization_bearer(&admin_token)
            .await;
        assert_eq!(staged.status_code(), 201, "{}", staged.text());
        let staged: Value = staged.json();
        let next_kid = staged["data"]["kid"].as_str().expect("kid").to_string();
        assert_eq!(staged["data"]["status"], "next");
        assert_ne!(next_kid, first_kid);

        let again = server
            .post(&app.path("/keys/next"))
            .authorization_bearer(&admin_token)
            .await;
        assert_eq!(again.json::<Value>()["data"]["kid"], next_kid.as_str());

        assert_eq!(
            published_kids(&server, app).await,
            vec![first_kid.clone(), next_kid.clone()],
            "the next key is published beside the active one"
        );
        let before_rotation = app.admin_token(&server).await;
        assert_eq!(
            kid_of(&before_rotation),
            first_kid,
            "a staged key signs nothing"
        );

        let rotated = server
            .post(&app.path("/keys/rotate"))
            .authorization_bearer(&admin_token)
            .await;
        assert_eq!(rotated.status_code(), 201, "{}", rotated.text());
        assert_eq!(rotated.json::<Value>()["data"]["kid"], next_kid.as_str());

        let after_rotation = app.admin_token(&server).await;
        assert_eq!(kid_of(&after_rotation), next_kid);
        assert_eq!(
            published_kids(&server, app).await,
            vec![next_kid.clone(), first_kid.clone()]
        );
        let still_valid = server
            .get(&app.path("/keys"))
            .authorization_bearer(&before_rotation)
            .await;
        assert_eq!(
            still_valid.status_code(),
            200,
            "a token of the previous key verifies through the grace: {}",
            still_valid.text()
        );

        assert_eq!(
            security_events(app, "signing_key_staged").await,
            2,
            "each request is audited, the repeat included"
        );
        assert_eq!(security_events(app, "signing_key_rotated").await, 1);
    });
}
