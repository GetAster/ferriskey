mod common;
use common::{ClientSpec, app, authorize, rt};
use ferriskey_core::PasswordHasherRepository;
use ferriskey_core::domain::crypto::HasherRepository;
use serde_json::{Value, json};
use uuid::Uuid;

#[test]
#[ignore = "requires PostgreSQL"]
fn passwordless_signup_verifies_the_delivered_email_and_resumes_once() {
    let app = app();
    rt().block_on(async {
        let server = app.server();
        let client = app.client(ClientSpec::public().with_direct_access()).await;
        sqlx::query("DELETE FROM credentials WHERE user_id IN (SELECT id FROM users WHERE realm_id=$1)")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        sqlx::query("UPDATE realm_settings SET passwordless_enabled=true, magic_link_enabled=true, user_registration_enabled=true WHERE realm_id=$1")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        let auth = authorize(&server, app, &client.client_id, &[]).await;
        let session = auth.cookie("FERRISKEY_SESSION");
        let email = format!("new-{}@example.com", Uuid::new_v4());
        let sent = server.post(&app.path("/login-actions/send-magic-link"))
            .add_cookie(session.clone()).json(&json!({"email":email})).await;
        assert_eq!(sent.status_code(),200,"{}",sent.text());
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE realm_id=$1 AND email=$2")
            .bind(app.realm_id).bind(&email).fetch_one(&app.pool).await.unwrap();
        assert_eq!(count,0,"requesting a link must not create an account");
        let login = server.post(&app.path("/login-actions/authenticate"))
            .add_cookie(session.clone()).add_query_param("client_id",&client.client_id)
            .json(&json!({"username":email,"password":"anything"})).await;
        assert!(!login.status_code().is_success());
        let grant = server.post(&app.path("/protocol/openid-connect/token"))
            .form(&json!({"grant_type":"password","client_id":client.client_id,"username":email,"password":"anything"})).await;
        assert!(!grant.status_code().is_success());
        let register = server.post(&app.path("/protocol/openid-connect/registrations"))
            .json(&json!({"email":"legacy@example.com","password":"Str0ng!Password#2026"})).await;
        assert!(!register.status_code().is_success());
        let reset = server.post(&app.path("/login-actions/forgot-password"))
            .json(&json!({"email":email})).await;
        assert!(!reset.status_code().is_success());

        // Replace only the random test token hash, so the actual HTTP verifier,
        // one-time consumption, captured email and OAuth continuation are tested.
        let token_id: Uuid = sqlx::query_scalar("SELECT token_id FROM magic_links WHERE email=$1 AND user_id IS NULL")
            .bind(&email).fetch_one(&app.pool).await.unwrap();
        let hash = PasswordHasherRepository::default().hash_magic_token("test-mail-secret").await.unwrap();
        sqlx::query("UPDATE magic_links SET token=$1 WHERE token_id=$2")
            .bind(hash.hash).bind(token_id).execute(&app.pool).await.unwrap();
        let wrong_browser = server.get(&app.path("/login-actions/verify-magic-link"))
            .add_query_param("token_id",token_id.to_string()).add_query_param("magic_token","test-mail-secret").await;
        assert!(!wrong_browser.status_code().is_success());
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE realm_id=$1 AND email=$2")
            .bind(app.realm_id).bind(&email).fetch_one(&app.pool).await.unwrap();
        assert_eq!(count,0,"the wrong browser must not create an account");
        let completed = server.get(&app.path("/login-actions/verify-magic-link"))
            .add_cookie(session.clone()).add_query_param("token_id",token_id.to_string()).add_query_param("magic_token","test-mail-secret").await;
        assert_eq!(completed.status_code(),200,"{}",completed.text());
        assert_eq!(completed.json::<Value>()["status"],"Success");
        assert!(completed.json::<Value>()["url"].as_str().unwrap().contains("code="));
        let (user_id, verified): (Uuid,bool) = sqlx::query_as("SELECT id,email_verified FROM users WHERE realm_id=$1 AND email=$2")
            .bind(app.realm_id).bind(&email).fetch_one(&app.pool).await.unwrap();
        assert!(verified);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials WHERE user_id=$1")
            .bind(user_id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(count,0,"signup never creates a bootstrap password");
        assert_eq!(user_created_events(app, user_id).await, 1,
            "an account an email link creates is audited as registration's are");
        let replay = server.get(&app.path("/login-actions/verify-magic-link"))
            .add_cookie(session).add_query_param("token_id",token_id.to_string()).add_query_param("magic_token","test-mail-secret").await;
        assert!(!replay.status_code().is_success());
        assert_eq!(user_created_events(app, user_id).await, 1, "a replay creates nothing");

        // Use another address to avoid the intentional per-recipient cooldown.
        let email = format!("existing-{}@example.com", Uuid::new_v4());
        sqlx::query("UPDATE users SET email=$2 WHERE id=$1")
            .bind(user_id).bind(&email).execute(&app.pool).await.unwrap();
        // A link delivered to the old contact must not verify a replacement email.
        let auth = authorize(&server, app, &client.client_id, &[]).await;
        let next_session = auth.cookie("FERRISKEY_SESSION");
        let sent = server.post(&app.path("/login-actions/send-magic-link"))
            .add_cookie(next_session.clone()).json(&json!({"email":email})).await;
        assert_eq!(sent.status_code(),200,"{}",sent.text());
        let next_id: Uuid = sqlx::query_scalar("SELECT token_id FROM magic_links WHERE user_id=$1")
            .bind(user_id).fetch_one(&app.pool).await.unwrap();
        let hash = PasswordHasherRepository::default().hash_magic_token("old-contact-secret").await.unwrap();
        sqlx::query("UPDATE magic_links SET token=$1 WHERE token_id=$2")
            .bind(hash.hash).bind(next_id).execute(&app.pool).await.unwrap();
        sqlx::query("UPDATE users SET email='replacement@example.com', email_verified=false WHERE id=$1")
            .bind(user_id).execute(&app.pool).await.unwrap();
        let changed = server.get(&app.path("/login-actions/verify-magic-link"))
            .add_cookie(next_session).add_query_param("token_id",next_id.to_string()).add_query_param("magic_token","old-contact-secret").await;
        assert!(!changed.status_code().is_success());
        let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id=$1")
            .bind(user_id).fetch_one(&app.pool).await.unwrap();
        assert!(!verified);
    });
}

/// `user_created` events naming one account.
async fn user_created_events(app: &common::TestApp, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE realm_id=$1 AND event_type='user_created' AND target_id=$2 AND actor_id=$2",
    )
    .bind(app.realm_id)
    .bind(user_id)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

/// Rows the audit log holds for one client address, oldest first.
async fn audit_rows(
    app: &common::TestApp,
    address: &str,
) -> Vec<(String, Option<String>, Option<String>, Value)> {
    sqlx::query_as(
        "SELECT event_type, ip_address, user_agent, COALESCE(details, '{}'::jsonb) FROM security_events WHERE realm_id=$1 AND ip_address=$2 ORDER BY created_at",
    )
    .bind(app.realm_id)
    .bind(address)
    .fetch_all(&app.pool)
    .await
    .unwrap()
}

#[test]
#[ignore = "requires PostgreSQL"]
fn throwaway_addresses_and_refused_sign_ins_are_turned_away_and_recorded_with_their_address() {
    let app = common::forwarded_app();
    rt().block_on(async {
        let server = app.server();
        let client = app.client(ClientSpec::public().with_direct_access()).await;
        sqlx::query("DELETE FROM credentials WHERE user_id IN (SELECT id FROM users WHERE realm_id=$1)")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        sqlx::query("UPDATE realm_settings SET passwordless_enabled=true, magic_link_enabled=true, user_registration_enabled=true WHERE realm_id=$1")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        let session = authorize(&server, app, &client.client_id, &[]).await.cookie("FERRISKEY_SESSION");
        let send = |email: String, address: &'static str| {
            server
                .post(&app.path("/login-actions/send-magic-link"))
                .add_header("x-forwarded-for", address)
                .add_header("user-agent", "probe/1.0")
                .add_cookie(session.clone())
                .json(&json!({ "email": email }))
        };

        // A throwaway domain, or any subdomain of one, gets no link and is told why.
        for email in ["probe@mailinator.com", "Probe@Sub.Mailinator.com"] {
            let refused = send(email.to_string(), "198.51.100.7").await;
            assert_eq!(refused.status_code(), 400, "{email}: {}", refused.text());
            assert!(refused.text().contains("disposable_email_domain"), "{}", refused.text());
        }
        let links: i64 = sqlx::query_scalar("SELECT count(*) FROM magic_links WHERE realm_id=$1 AND email LIKE '%mailinator.com'")
            .bind(app.realm_id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(links, 0);
        let ordinary = send(format!("person-{}@example.com", Uuid::new_v4()), "198.51.100.7").await;
        assert_eq!(ordinary.status_code(), 200, "{}", ordinary.text());

        let rows = audit_rows(app, "198.51.100.7").await;
        let refusals: Vec<_> = rows
            .iter()
            .filter(|(kind, _, _, details)| kind == "email_not_sent" && details["reason"] == "disposable_email_domain")
            .collect();
        assert_eq!(refusals.len(), 2, "{rows:?}");
        for (_, ip, agent, details) in refusals {
            assert_eq!(ip.as_deref(), Some("198.51.100.7"));
            assert_eq!(agent.as_deref(), Some("probe/1.0"));
            assert_eq!(details["domain"], "mailinator.com");
        }

        // A guessed sign-in link is refused and recorded against its address.
        let guessed = server
            .get(&app.path("/login-actions/verify-magic-link"))
            .add_header("x-forwarded-for", "198.51.100.8")
            .add_query_param("token_id", Uuid::new_v4().to_string())
            .add_query_param("magic_token", "guess")
            .await;
        assert!(!guessed.status_code().is_success());
        let rows = audit_rows(app, "198.51.100.8").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "login_failure");
        assert_eq!(rows[0].3["method"], "email_link");
        assert_eq!(rows[0].3["reason"], "invalid_magic_link");

        // One address cannot turn a flood of failures into a flood of audit
        // rows: the budget allows a burst of one minute's worth, then refills
        // at that rate, so the bound depends on how long the flood took.
        let budget = ferriskey_core::domain::trident::services::SIGN_IN_FAILURE_RECORDS_PER_MINUTE;
        let flood = budget * 3;
        let started = std::time::Instant::now();
        for _ in 0..flood {
            let refused = server
                .get(&app.path("/login-actions/verify-magic-link"))
                .add_header("x-forwarded-for", "198.51.100.9")
                .add_query_param("token_id", Uuid::new_v4().to_string())
                .add_query_param("magic_token", "guess")
                .await;
            assert!(!refused.status_code().is_success());
        }
        let refilled = (started.elapsed().as_secs_f64() * f64::from(budget) / 60.0).ceil() as u32;
        let recorded = audit_rows(app, "198.51.100.9").await.len() as u32;
        assert!(recorded >= budget, "the first {budget} failures are recorded: {recorded}");
        assert!(
            recorded <= budget + refilled && recorded < flood,
            "{recorded} rows for {flood} failures; the budget allows {budget} + {refilled}"
        );

        // Password registration refuses the same domains, before creating anything.
        sqlx::query("UPDATE realm_settings SET passwordless_enabled=false WHERE realm_id=$1")
            .bind(app.realm_id).execute(&app.pool).await.unwrap();
        let register = server
            .post(&app.path("/protocol/openid-connect/registrations"))
            .add_header("x-forwarded-for", "198.51.100.10")
            .json(&json!({"email": "someone@mailinator.com", "password": "Str0ng!Password#2026"}))
            .await;
        assert_eq!(register.status_code(), 400, "{}", register.text());
        assert!(register.text().contains("disposable_email_domain"));
        let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE realm_id=$1 AND email='someone@mailinator.com'")
            .bind(app.realm_id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(accounts, 0);
        let rows = audit_rows(app, "198.51.100.10").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].3["reason"], "disposable_email_domain");
        assert_eq!(rows[0].3["flow"], "registration");
    });
}
