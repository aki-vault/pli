#[path = "support/files.rs"]
mod files;
#[path = "support/provider.rs"]
mod provider;
#[path = "support/s3.rs"]
mod s3;

use axum::http::{Method, StatusCode};
use files::{CONTENT, FileServer, NAME, PART_BYTES, hex};
use pli_server::{Metrics, now, purge, purge_files};
use provider::{ALICE, Account, BOB};
use serde_json::Value;

const FIVE_GIB: u64 = 5 * 1024 * 1024 * 1024;
const STREAM_CHUNK_BYTES: u64 = 64 * 1024;
const STREAM_TAG_BYTES: u64 = 16;
const TWO_KEYS_HEADER: u64 = 3_400;
const OVER_HALF_OF_FIVE_GIB: u64 = 2_700_000_000;
const MIB: usize = 1024 * 1024;
const SEVEN_DAYS: i64 = 7 * 86_400;
const A_MINUTE: i64 = 60;
const ONE_DAY_LATER: i64 = 86_401;

async fn requested_by(server: &FileServer, account: Account) -> String {
    let token = server.provider.access_token(account);
    let key = pli_crypto::generate_identity();
    let (status, _) = server
        .send(Method::PUT, "/api/key", Some(&token), key.public.as_bytes())
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, id) = server
        .send(
            Method::POST,
            "/api/requests?expires=1d&label=Dump",
            Some(&token),
            b"",
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    String::from_utf8(id).unwrap()
}

async fn start_drop(server: &FileServer, id: &str) -> (StatusCode, String) {
    let (status, body) = server
        .send(
            Method::POST,
            &format!("/api/requests/{id}/file"),
            None,
            NAME,
        )
        .await;
    let token = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|created| created["token"].as_str().map(str::to_string))
        .unwrap_or_default();
    (status, token)
}

fn part_uri(id: &str, number: u32, size: usize) -> String {
    format!("/api/requests/{id}/parts/{number}?size={size}")
}

async fn upload_parts(server: &FileServer, id: &str, token: &str) -> usize {
    for (number, part) in (1..).zip(CONTENT.chunks(PART_BYTES)) {
        server
            .put_part_at(&part_uri(id, number, part.len()), token, part)
            .await;
    }
    CONTENT.chunks(PART_BYTES).count()
}

async fn complete_drop(server: &FileServer, id: &str, token: &str, parts: usize) -> StatusCode {
    server
        .complete_at(&format!("/api/requests/{id}"), token, parts)
        .await
}

async fn drop_page_is_open(server: &FileServer, id: &str) -> bool {
    let (status, page) = server
        .send(Method::GET, &format!("/d/{id}"), None, b"")
        .await;
    assert_eq!(status, StatusCode::OK);
    String::from_utf8(page).unwrap().contains("data-member-key")
}

async fn fetch_drop(server: &FileServer, account: Account, id: &str) -> (StatusCode, Value) {
    let token = server.provider.access_token(account);
    let (status, body) = server
        .send(
            Method::GET,
            &format!("/api/requests/{id}/file"),
            Some(&token),
            b"",
        )
        .await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_file_drop_takes_the_request_only_once_its_upload_completes() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;

    let (started, token) = start_drop(&server, &id).await;
    let parts = upload_parts(&server, &id, &token).await;
    let open_while_uploading = drop_page_is_open(&server, &id).await;
    let completed = complete_drop(&server, &id, &token, parts).await;
    let open_after = drop_page_is_open(&server, &id).await;
    let (fetched, drop) = fetch_drop(&server, ALICE, &id).await;
    let stored = reqwest::get(drop["url"].as_str().unwrap_or("http://invalid"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    assert_eq!(started, StatusCode::CREATED);
    assert!(open_while_uploading);
    assert_eq!(completed, StatusCode::NO_CONTENT);
    assert!(!open_after);
    assert_eq!(fetched, StatusCode::OK);
    assert_eq!(drop["name"], hex(NAME));
    assert_eq!(stored.as_ref(), CONTENT);
}

#[tokio::test]
async fn starting_again_replaces_the_upload_left_behind_by_a_reload() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, first) = start_drop(&server, &id).await;
    server
        .put_part_at(&part_uri(&id, 1, CONTENT.len()), &first, CONTENT)
        .await;

    let (restarted, second) = start_drop(&server, &id).await;
    let (stale, _) = server.part_url_at(&part_uri(&id, 2, 1), &first).await;
    let parts = upload_parts(&server, &id, &second).await;
    let completed = complete_drop(&server, &id, &second, parts).await;

    assert_eq!(restarted, StatusCode::CREATED);
    assert_eq!(stale, StatusCode::NOT_FOUND);
    assert_eq!(completed, StatusCode::NO_CONTENT);
    assert_eq!(server.s3.pending_uploads(), 0);
    assert_eq!(server.s3.object(&id).as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn a_filled_request_cannot_start_another_file() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    let parts = upload_parts(&server, &id, &token).await;
    complete_drop(&server, &id, &token, parts).await;

    let (again, _) = start_drop(&server, &id).await;
    let replayed = complete_drop(&server, &id, &token, parts).await;
    let (part, _) = server.part_url_at(&part_uri(&id, 1, 1), &token).await;

    assert_eq!(again, StatusCode::NOT_FOUND);
    assert_eq!(replayed, StatusCode::NO_CONTENT);
    assert_eq!(part, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.pending_uploads(), 0);
}

#[tokio::test]
async fn a_dropped_file_over_five_gibibytes_is_refused_and_the_request_stays_open() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    let parts = upload_parts(&server, &id, &token).await;
    server.s3.report_every_part_as(OVER_HALF_OF_FIVE_GIB);

    let completed = complete_drop(&server, &id, &token, parts).await;

    assert_eq!(completed, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(server.s3.pending_uploads(), 0);
    assert!(drop_page_is_open(&server, &id).await);
}

#[tokio::test]
async fn a_dropped_file_of_five_gibibytes_is_accepted() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    let parts = upload_parts(&server, &id, &token).await;
    let stored = FIVE_GIB + FIVE_GIB / STREAM_CHUNK_BYTES * STREAM_TAG_BYTES + TWO_KEYS_HEADER;
    server
        .s3
        .report_every_part_as(stored.div_ceil(parts as u64));

    let completed = complete_drop(&server, &id, &token, parts).await;

    assert_eq!(completed, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn only_the_member_who_asked_fetches_the_dropped_file() {
    let server = FileServer::start().await;
    let id = dropped(&server).await;
    requested_by(&server, BOB).await;

    let (by_bob, _) = fetch_drop(&server, BOB, &id).await;
    let (by_nobody, _) = server
        .send(Method::GET, &format!("/api/requests/{id}/file"), None, b"")
        .await;

    assert_eq!(by_bob, StatusCode::NOT_FOUND);
    assert_eq!(by_nobody, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_file_name_dropped_in_clear_is_refused() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;

    let (status, _) = server
        .send(
            Method::POST,
            &format!("/api/requests/{id}/file"),
            None,
            b"dump.sql",
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

async fn dropped(server: &FileServer) -> String {
    let id = requested_by(server, ALICE).await;
    let (_, token) = start_drop(server, &id).await;
    let parts = upload_parts(server, &id, &token).await;
    assert_eq!(
        complete_drop(server, &id, &token, parts).await,
        StatusCode::NO_CONTENT
    );
    id
}

#[tokio::test]
async fn a_dropped_file_the_member_deletes_leaves_the_bucket_at_the_next_purge() {
    let server = FileServer::start().await;
    let id = dropped(&server).await;
    let token = server.provider.access_token(ALICE);

    let (deleted, _) = server
        .send(
            Method::DELETE,
            &format!("/api/requests/{id}"),
            Some(&token),
            b"",
        )
        .await;
    let (fetched, _) = fetch_drop(&server, ALICE, &id).await;
    purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();

    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert_eq!(fetched, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn a_dropped_file_leaves_the_bucket_seven_days_after_it_arrived() {
    let server = FileServer::start().await;
    let id = dropped(&server).await;
    let metrics = Metrics::default();

    purge(&server.store, None, &metrics, now() + SEVEN_DAYS - A_MINUTE)
        .await
        .unwrap();
    purge_files(
        &server.store,
        &server.storage,
        now() + SEVEN_DAYS - A_MINUTE,
    )
    .await
    .unwrap();
    let (before, _) = fetch_drop(&server, ALICE, &id).await;
    let kept = server.s3.object(&id).is_some();
    purge(&server.store, None, &metrics, now() + SEVEN_DAYS + A_MINUTE)
        .await
        .unwrap();
    purge_files(
        &server.store,
        &server.storage,
        now() + SEVEN_DAYS + A_MINUTE,
    )
    .await
    .unwrap();
    let (after, _) = fetch_drop(&server, ALICE, &id).await;

    assert_eq!(before, StatusCode::OK);
    assert!(kept);
    assert_eq!(after, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn the_purge_abandons_a_drop_still_uploading_when_its_request_expires() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    server
        .put_part_at(&part_uri(&id, 1, CONTENT.len()), &token, CONTENT)
        .await;

    purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();
    let pending = server.s3.pending_uploads();
    purge_files(&server.store, &server.storage, now() + ONE_DAY_LATER)
        .await
        .unwrap();

    assert_eq!(pending, 1);
    assert_eq!(server.s3.pending_uploads(), 0);
}

#[tokio::test]
async fn a_file_left_behind_by_a_text_drop_is_not_reported_as_received() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    let parts = upload_parts(&server, &id, &token).await;
    let (texted, _) = server
        .send(
            Method::POST,
            &format!("/api/requests/{id}/drop"),
            None,
            CONTENT,
        )
        .await;
    purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();

    let completed = complete_drop(&server, &id, &token, parts).await;

    assert_eq!(texted, StatusCode::NO_CONTENT);
    assert_eq!(completed, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.pending_uploads(), 0);
}

#[tokio::test]
async fn the_purge_removes_a_file_completed_after_its_request_was_closed() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;
    upload_parts(&server, &id, &token).await;
    server.s3.put_object(&id, CONTENT);

    purge_files(&server.store, &server.storage, now() + ONE_DAY_LATER)
        .await
        .unwrap();

    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn a_leaked_request_link_cannot_store_more_than_five_gigabytes() {
    let server = FileServer::start().await;
    let id = requested_by(&server, ALICE).await;
    let (_, token) = start_drop(&server, &id).await;

    let (sized, _) = server
        .part_url_at(&part_uri(&id, 1, 16 * MIB), &token)
        .await;
    let (without_size, _) = server
        .part_url_at(&format!("/api/requests/{id}/parts/1"), &token)
        .await;
    let (too_big, _) = server
        .part_url_at(&part_uri(&id, 1, 17 * MIB), &token)
        .await;
    let (last, _) = server.part_url_at(&part_uri(&id, 321, MIB), &token).await;
    let (beyond, _) = server.part_url_at(&part_uri(&id, 322, MIB), &token).await;

    assert_eq!(sized, StatusCode::OK);
    assert_eq!(without_size, StatusCode::BAD_REQUEST);
    assert_eq!(too_big, StatusCode::BAD_REQUEST);
    assert_eq!(last, StatusCode::OK);
    assert_eq!(beyond, StatusCode::BAD_REQUEST);
}
