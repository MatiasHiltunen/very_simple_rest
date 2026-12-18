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

const TEST_JWT_SECRET: &str = "lifecycle-hooks-secret";

rest_api_from_eon!("tests/fixtures/lifecycle_hooks_api.eon");

#[derive(Serialize)]
struct TestClaims {
    sub: i64,
    roles: Vec<String>,
    exp: usize,
}

#[actix_web::test]
async fn lifecycle_hooks_increment_and_decrement_counters_atomically() {
    unsafe {
        std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
    }

    let database_url = unique_sqlite_url("lifecycle_hooks");
    let pool = connect(&database_url)
        .await
        .expect("database should connect");

    query(
        "CREATE TABLE topic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            upvote_count INTEGER NOT NULL,
            bookmark_count INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("topic schema should apply");
    query(
        "CREATE TABLE topic_engagement (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic_id INTEGER NOT NULL REFERENCES topic(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL,
            engagement_type TEXT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("topic_engagement schema should apply");
    query(
        "CREATE UNIQUE INDEX uidx_topic_engagement_topic_id_user_id_engagement_type
         ON topic_engagement (topic_id, user_id, engagement_type)",
    )
    .execute(&pool)
    .await
    .expect("unique index should apply");

    let app = test::init_service(App::new().service(
        scope("/api").configure(|cfg| lifecycle_hooks_api::configure(cfg, pool.clone())),
    ))
    .await;

    let alice_token = issue_token(10, &["user"]);
    let bob_token = issue_token(20, &["user"]);

    // Create a topic with zeroed counters.
    let create_topic = test::TestRequest::post()
        .uri("/api/topic")
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .set_json(json!({
            "title": "Nordic Bridge",
            "upvote_count": 0,
            "bookmark_count": 0
        }))
        .to_request();
    let topic_res = test::call_service(&app, create_topic).await;
    assert_eq!(topic_res.status(), StatusCode::CREATED);
    let topic: lifecycle_hooks_api::Topic = test::read_body_json(topic_res).await;
    let topic_id = topic.id.expect("created topic should have id");
    assert_eq!(topic.upvote_count, 0);
    assert_eq!(topic.bookmark_count, 0);

    // 1. POST upvote increments upvote_count by 1, leaving bookmark_count unchanged.
    let upvote_req = test::TestRequest::post()
        .uri("/api/topic_engagement")
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .set_json(json!({
            "topic_id": topic_id,
            "engagement_type": "upvote"
        }))
        .to_request();
    let upvote_res = test::call_service(&app, upvote_req).await;
    assert_eq!(upvote_res.status(), StatusCode::CREATED);
    let upvote: lifecycle_hooks_api::TopicEngagement = test::read_body_json(upvote_res).await;
    let upvote_id = upvote.id.expect("created engagement should have id");

    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 1);
    assert_eq!(topic.bookmark_count, 0);

    // 2. Duplicate upvote violates UNIQUE constraint and rolls back without incrementing.
    let dup_upvote_req = test::TestRequest::post()
        .uri("/api/topic_engagement")
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .set_json(json!({
            "topic_id": topic_id,
            "engagement_type": "upvote"
        }))
        .to_request();
    let dup_upvote_res = test::call_service(&app, dup_upvote_req).await;
    assert!(!dup_upvote_res.status().is_success());

    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 1);
    assert_eq!(topic.bookmark_count, 0);

    // 3. POST bookmark increments bookmark_count by `by: 2` and leaves upvote_count untouched.
    let bookmark_req = test::TestRequest::post()
        .uri("/api/topic_engagement")
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .set_json(json!({
            "topic_id": topic_id,
            "engagement_type": "bookmark"
        }))
        .to_request();
    let bookmark_res = test::call_service(&app, bookmark_req).await;
    assert_eq!(bookmark_res.status(), StatusCode::CREATED);
    let bookmark: lifecycle_hooks_api::TopicEngagement = test::read_body_json(bookmark_res).await;
    let bookmark_id = bookmark.id.expect("created bookmark should have id");

    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 1);
    assert_eq!(topic.bookmark_count, 2);

    // 4. Non-owner DELETE fails with 404 and does not decrement.
    let unauthorized_delete = test::TestRequest::delete()
        .uri(&format!("/api/topic_engagement/{upvote_id}"))
        .insert_header(("Authorization", format!("Bearer {bob_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, unauthorized_delete).await.status(),
        StatusCode::NOT_FOUND
    );
    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 1);

    // 5. Owner DELETE decrements upvote_count to 0.
    let delete_upvote = test::TestRequest::delete()
        .uri(&format!("/api/topic_engagement/{upvote_id}"))
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, delete_upvote).await.status(),
        StatusCode::OK
    );
    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 0);
    assert_eq!(topic.bookmark_count, 2);

    // 6. Re-deleting returns 404 and does not underflow.
    let repeat_delete = test::TestRequest::delete()
        .uri(&format!("/api/topic_engagement/{upvote_id}"))
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, repeat_delete).await.status(),
        StatusCode::NOT_FOUND
    );
    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 0);

    // 7. Clamp check: lower bookmark_count to 1, then remove via custom DeleteResource action (`by: 2`) -> clamps to 0.
    query("UPDATE topic SET bookmark_count = 1 WHERE id = ?")
        .bind(topic_id)
        .execute(&pool)
        .await
        .expect("manual counter adjustment should succeed");
    let remove_bookmark = test::TestRequest::post()
        .uri(&format!("/api/topic_engagement/{bookmark_id}/remove"))
        .insert_header(("Authorization", format!("Bearer {alice_token}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, remove_bookmark).await.status(),
        StatusCode::OK
    );
    let topic = {
        let req = test::TestRequest::get()
            .uri(&format!("/api/topic/{topic_id}"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        test::read_body_json::<lifecycle_hooks_api::Topic, _>(res).await
    };
    assert_eq!(topic.upvote_count, 0);
    assert_eq!(topic.bookmark_count, 0);
}

fn issue_token(user_id: i64, roles: &[&str]) -> String {
    encode(
        &Header::default(),
        &TestClaims {
            sub: user_id,
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            exp: 4_102_444_800,
        },
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
    )
    .expect("test token should encode")
}

fn unique_sqlite_url(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time should be monotonic enough")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("vsr_{prefix}_{nanos}.db"));
    format!("sqlite:{}?mode=rwc", path.display())
}
