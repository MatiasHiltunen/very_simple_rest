// Legacy environment fixtures; production code still denies unsafe.
#![allow(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{EncodingKey, Header, encode};
use serde::Serialize;
use serde_json::{Value, json};
use very_simple_rest::actix_web::{App, http::StatusCode, test};
use very_simple_rest::db::{connect, query};
use very_simple_rest::prelude::*;
use very_simple_rest::rest_api_from_eon;

const TEST_JWT_SECRET: &str = "read-augmentations-secret";

rest_api_from_eon!("tests/fixtures/read_augmentations_api.eon");

#[derive(Serialize)]
struct TestClaims {
    sub: i64,
    roles: Vec<String>,
    exp: usize,
}

#[actix_web::test]
async fn read_augmentations_batch_aggregate_exists_and_embed_with_policies_and_contexts() {
    unsafe {
        std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
    }

    let database_url = unique_sqlite_url("read_augmentations");
    let pool = connect(&database_url)
        .await
        .expect("database should connect");

    query(
        "CREATE TABLE topic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL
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
        "CREATE TABLE topic_comment (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic_id INTEGER NOT NULL REFERENCES topic(id) ON DELETE CASCADE,
            body TEXT NOT NULL,
            published INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .expect("topic_comment schema should apply");

    let app = test::init_service(App::new().service(
        scope("/api").configure(|cfg| read_augmentations_api::configure(cfg, pool.clone())),
    ))
    .await;

    let alice_token = issue_token(10, &["user"]);
    let bob_token = issue_token(20, &["user"]);
    let admin_token = issue_token(1, &["admin"]);

    // Seed two topics.
    let t1_res = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/topic")
            .insert_header(("Authorization", format!("Bearer {alice_token}")))
            .set_json(json!({ "title": "Topic One" }))
            .to_request(),
    )
    .await;
    assert_eq!(t1_res.status(), StatusCode::CREATED);
    let t1: Value = test::read_body_json(t1_res).await;
    let t1_id = t1["id"].as_i64().expect("topic 1 id");
    assert_eq!(t1["upvote_count"], 0);
    assert_eq!(t1["viewer_has_upvoted"], false);
    assert_eq!(t1["comments"], json!([]));

    let t2_res = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/topic")
            .insert_header(("Authorization", format!("Bearer {alice_token}")))
            .set_json(json!({ "title": "Topic Two" }))
            .to_request(),
    )
    .await;
    assert_eq!(t2_res.status(), StatusCode::CREATED);
    let t2: Value = test::read_body_json(t2_res).await;
    let t2_id = t2["id"].as_i64().expect("topic 2 id");

    // Seed engagements: Alice + Bob upvote t1, Alice bookmarks t1, nobody upvotes t2.
    for (token, topic_id, kind) in [
        (&alice_token, t1_id, "upvote"),
        (&bob_token, t1_id, "upvote"),
        (&alice_token, t1_id, "bookmark"),
    ] {
        let res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic_engagement")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .set_json(json!({ "topic_id": topic_id, "engagement_type": kind }))
                .to_request(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    // Seed 4 comments on t1: 3 published + 1 draft (hidden by TopicComment policies.read).
    for (body, published) in [
        ("c1", true),
        ("c2", true),
        ("c3-draft", false),
        ("c4", true),
    ] {
        let res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic_comment")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "topic_id": t1_id, "body": body, "published": published }))
                .to_request(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    // 1. Anonymous list with `context=card`: counts work, viewer_has_upvoted is false, comments omitted.
    let anon_card_res = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/topic?context=card&sort=id&order=asc")
            .to_request(),
    )
    .await;
    assert_eq!(anon_card_res.status(), StatusCode::OK);
    let anon_card: Value = test::read_body_json(anon_card_res).await;
    assert_eq!(anon_card["items"][0]["id"], t1_id);
    assert_eq!(anon_card["items"][0]["upvote_count"], 2);
    assert_eq!(anon_card["items"][0]["viewer_has_upvoted"], false);
    assert!(anon_card["items"][0].get("comments").is_none());
    assert_eq!(anon_card["items"][1]["id"], t2_id);
    assert_eq!(anon_card["items"][1]["upvote_count"], 0);
    assert_eq!(anon_card["items"][1]["viewer_has_upvoted"], false);

    // 2. Authenticated Alice list with `context=detail`:
    //    viewer_has_upvoted is true on t1 and false on t2;
    //    comments returns top 2 published comments sorted Desc (c4, c2), excluding draft c3-draft!
    let alice_detail_res = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/topic?context=detail&sort=id&order=asc")
            .insert_header(("Authorization", format!("Bearer {alice_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(alice_detail_res.status(), StatusCode::OK);
    let alice_detail: Value = test::read_body_json(alice_detail_res).await;
    assert_eq!(alice_detail["items"][0]["upvote_count"], 2);
    assert_eq!(alice_detail["items"][0]["viewer_has_upvoted"], true);
    let comments = alice_detail["items"][0]["comments"]
        .as_array()
        .expect("comments array");
    assert_eq!(comments.len(), 2);
    assert_eq!(comments[0]["body"], "c4");
    assert_eq!(comments[1]["body"], "c2");
    assert_eq!(alice_detail["items"][1]["comments"], json!([]));

    // 3. Single item GET as admin: admin_bypass on TopicComment allows draft c3-draft in top 2 Desc (c4, c3-draft)!
    let admin_item_res = test::call_service(
        &app,
        test::TestRequest::get()
            .uri(&format!("/api/topic/{t1_id}?context=detail"))
            .insert_header(("Authorization", format!("Bearer {admin_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(admin_item_res.status(), StatusCode::OK);
    let admin_item: Value = test::read_body_json(admin_item_res).await;
    assert_eq!(admin_item["upvote_count"], 2);
    assert_eq!(admin_item["viewer_has_upvoted"], false);
    let admin_comments = admin_item["comments"]
        .as_array()
        .expect("admin comments array");
    assert_eq!(admin_comments.len(), 2);
    assert_eq!(admin_comments[0]["body"], "c4");
    assert_eq!(admin_comments[1]["body"], "c3-draft");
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
