use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pli_server::{Anonymous, Site, Store, app, sentry_options};
use sentry::protocol::Event;
use std::path::Path;
use tempfile::TempDir;
use tower::ServiceExt;

const AGE_FILE: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nCIPHERTEXT-MARKER-c41d07";
const SHARE_ID: &str = "4f1c2a9e7b3d5f60a8e2c4b6d8f0a1b3";

async fn send(app: &Router, uri: &str, body: &[u8]) -> (StatusCode, String) {
    let request = Request::post(uri).body(Body::from(body.to_vec())).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn break_database(path: &Path) {
    let size = std::fs::metadata(path).unwrap().len() as usize;
    std::fs::write(path, vec![0u8; size]).unwrap();
}

fn serialized(events: &[Event<'static>]) -> String {
    serde_json::to_string(events).unwrap()
}

#[test]
fn an_internal_error_reaches_sentry_without_the_share_id_or_content() {
    let dir = TempDir::new().unwrap();
    let database = dir.path().join("pli.db");
    let store = Store::open(&database).unwrap();
    let app = app(
        store,
        dir.path(),
        Site::default(),
        None,
        None,
        Anonymous::default(),
        Default::default(),
        None,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut id = String::new();

    let events = sentry::test::with_captured_events_options(
        || {
            runtime.block_on(async {
                id = send(&app, "/api/secrets?expires=1h", AGE_FILE).await.1;
                break_database(&database);
                let (status, _) = send(&app, &format!("/api/secrets/{id}/reveal"), b"").await;
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            })
        },
        sentry::apply_defaults(sentry_options()),
    );

    assert_eq!(events.len(), 1);
    assert!(!serialized(&events).contains(&id));
    assert!(!serialized(&events).contains("CIPHERTEXT-MARKER"));
}

#[test]
fn a_share_id_in_a_panic_message_is_redacted() {
    let events = sentry::test::with_captured_events_options(
        || {
            let _ = std::panic::catch_unwind(|| panic!("cannot read share {SHARE_ID}"));
        },
        sentry::apply_defaults(sentry_options()),
    );

    assert_eq!(events.len(), 1);
    assert!(serialized(&events).contains("cannot read share"));
    assert!(!serialized(&events).contains(SHARE_ID));
}
