// Legacy environment fixtures; production code still denies unsafe.
#![allow(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{EncodingKey, Header, encode};
use serde::Serialize;
use serde_json::json;
use very_simple_rest::actix_web::{App, http::StatusCode, test};
use very_simple_rest::db::{connect, query};
use very_simple_rest::prelude::*;
use very_simple_rest::rest_api_from_eon;

const TEST_JWT_SECRET: &str = "public-create-secret";

rest_api_from_eon!("tests/fixtures/public_create_api.eon");

#[derive(Serialize)]
struct TestClaims {
    sub: i64,
    roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<i64>,
    exp: usize,
}

#[actix_web::test]
async fn public_create_and_nullable_claim_stamps_work_for_anonymous_and_authenticated_callers() {
    unsafe {
        std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
    }

    let database_url = unique_sqlite_url("public_create");
    let pool = connect(&database_url)
        .await
        .expect("database should connect");

    query(
        "CREATE TABLE analytics_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            tenant_id INTEGER,
            user_id INTEGER
        )",
    )
    .execute(&pool)
    .await
    .expect("analytics_event schema should apply");
    query(
        "CREATE TABLE onboarding_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            step TEXT NOT NULL,
            tenant_id INTEGER,
            user_id INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("onboarding_event schema should apply");

    let app = test::init_service(App::new().service(
        scope("/api").configure(|cfg| public_create_api::configure(cfg, pool.clone())),
    ))
    .await;

    // 1. Anonymous create on access.create = public succeeds without leaking body or Location.
    let anon_create = test::TestRequest::post()
        .uri("/api/analytics_event")
        .set_json(json!({ "event": "landing_view" }))
        .to_request();
    let anon_response = test::call_service(&app, anon_create).await;
    assert_eq!(anon_response.status(), StatusCode::CREATED);
    assert!(anon_response.headers().get("Location").is_none());
    assert!(test::read_body(anon_response).await.is_empty());

    // 2. Authenticated user without tenant_id claim stamps user_id and NULL tenant_id.
    let onboarding_token = issue_token(2, &["user"], None);
    let user_create = test::TestRequest::post()
        .uri("/api/analytics_event")
        .insert_header(("Authorization", format!("Bearer {onboarding_token}")))
        .set_json(json!({ "event": "signup_started" }))
        .to_request();
    let user_response = test::call_service(&app, user_create).await;
    assert_eq!(user_response.status(), StatusCode::CREATED);

    // 3. Authenticated user with tenant_id claim stamps both user_id and tenant_id.
    let tenant_token = issue_token(3, &["user"], Some(42));
    let tenant_create = test::TestRequest::post()
        .uri("/api/analytics_event")
        .insert_header(("Authorization", format!("Bearer {tenant_token}")))
        .set_json(json!({ "event": "dashboard_view" }))
        .to_request();
    let tenant_response = test::call_service(&app, tenant_create).await;
    assert_eq!(tenant_response.status(), StatusCode::CREATED);

    // 4. Anonymous read is still rejected; admin reads all 3 stamped rows.
    let anon_read = test::TestRequest::get()
        .uri("/api/analytics_event")
        .to_request();
    assert_eq!(
        test::call_service(&app, anon_read).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let admin_token = issue_token(1, &["admin"], None);
    let admin_read = test::TestRequest::get()
        .uri("/api/analytics_event?sort=id&order=asc")
        .insert_header(("Authorization", format!("Bearer {admin_token}")))
        .to_request();
    let admin_response = test::call_service(&app, admin_read).await;
    assert_eq!(admin_response.status(), StatusCode::OK);
    let list: public_create_api::AnalyticsEventListResponse =
        test::read_body_json(admin_response).await;
    assert_eq!(list.total, 3);
    assert_eq!(list.items[0].event, "landing_view");
    assert_eq!(list.items[0].tenant_id, None);
    assert_eq!(list.items[0].user_id, None);
    assert_eq!(list.items[1].event, "signup_started");
    assert_eq!(list.items[1].tenant_id, None);
    assert_eq!(list.items[1].user_id, Some(2));
    assert_eq!(list.items[2].event, "dashboard_view");
    assert_eq!(list.items[2].tenant_id, Some(42));
    assert_eq!(list.items[2].user_id, Some(3));

    // 5. Authenticated-create resource with value_or_null still requires auth,
    //    but allows missing tenant_id claim during onboarding.
    let anon_onboarding = test::TestRequest::post()
        .uri("/api/onboarding_event")
        .set_json(json!({ "step": "profile" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, anon_onboarding).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let auth_onboarding = test::TestRequest::post()
        .uri("/api/onboarding_event")
        .insert_header(("Authorization", format!("Bearer {onboarding_token}")))
        .set_json(json!({ "step": "profile" }))
        .to_request();
    assert_eq!(
        test::call_service(&app, auth_onboarding).await.status(),
        StatusCode::CREATED
    );

    let onboarding_read = test::TestRequest::get()
        .uri("/api/onboarding_event")
        .insert_header(("Authorization", format!("Bearer {admin_token}")))
        .to_request();
    let onboarding_response = test::call_service(&app, onboarding_read).await;
    assert_eq!(onboarding_response.status(), StatusCode::OK);
    let onboarding_list: public_create_api::OnboardingEventListResponse =
        test::read_body_json(onboarding_response).await;
    assert_eq!(onboarding_list.total, 1);
    assert_eq!(onboarding_list.items[0].tenant_id, None);
    assert_eq!(onboarding_list.items[0].user_id, 2);
}

fn issue_token(user_id: i64, roles: &[&str], tenant_id: Option<i64>) -> String {
    encode(
        &Header::default(),
        &TestClaims {
            sub: user_id,
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            tenant_id,
            exp: (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock should be after epoch")
                .as_secs()
                + 3600) as usize,
        },
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
    )
    .expect("token should encode")
}

fn unique_sqlite_url(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("vsr_{prefix}_{nanos}.db"));
    format!("sqlite:{}?mode=rwc", path.to_string_lossy().replace('\\', "/"))
}
