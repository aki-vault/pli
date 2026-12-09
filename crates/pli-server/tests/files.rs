#[path = "support/files.rs"]
mod files;
#[path = "support/provider.rs"]
mod provider;
#[path = "support/s3.rs"]
mod s3;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use files::{CONTENT, FileServer, NAME, PART_BYTES, VISITOR, hex};
use http_body_util::BodyExt;
use pli_server::{Anonymous, Store, now, purge_files};
use provider::{ALICE, BOB, CAROL};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

const LINK_LAPSED: i64 = 61;
const ONE_DAY_LATER: i64 = 86_401;
const UPLOAD_LINK_LAPSED: i64 = 15 * 60 + 1;

#[tokio::test]
async fn a_member_shares_a_file_that_goes_straight_to_the_bucket_and_back() {
    let server = FileServer::start().await;

    let id = server.share().await;
    let (status, download) = server.download(&id).await;
    let fetched = reqwest::get(download["url"].as_str().unwrap())
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    assert_eq!(status, StatusCode::OK);
    assert_eq!(download["name"], hex(NAME));
    assert_eq!(fetched.as_ref(), CONTENT);
    assert_eq!(server.s3.object(&id).as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn a_shared_file_can_be_downloaded_three_times_and_no_more() {
    let server = FileServer::start().await;
    let id = server.share().await;

    let mut left = Vec::new();
    for _ in 0..3 {
        let (status, download) = server.download(&id).await;
        assert_eq!(status, StatusCode::OK);
        left.push(download["left"].as_i64().unwrap());
    }
    let (fourth, link) = server.download(&id).await;

    assert_eq!(left, [2, 1, 0]);
    assert_eq!(fourth, StatusCode::NOT_FOUND);
    assert_eq!(link, Value::Null);
}

#[tokio::test]
async fn closing_anonymous_creation_refuses_anonymous_files() {
    let closed = Anonymous {
        enabled: false,
        ..Anonymous::default()
    };
    let server = FileServer::start_with(TempDir::new().unwrap(), closed).await;

    let (status, _) = server
        .create_anonymously("expires=1h&size=100", VISITOR)
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_file_name_sent_in_clear_is_refused() {
    let server = FileServer::start().await;
    let token = server.provider.access_token(BOB);

    let (status, _) = server
        .send(
            Method::POST,
            "/api/files?expires=1d",
            Some(&token),
            b"dump-production.sql.gz",
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_purge_deletes_the_object_once_the_last_download_link_has_lapsed() {
    let server = FileServer::start().await;
    let id = server.share().await;
    for _ in 0..3 {
        server.download(&id).await;
    }

    let early = purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();
    let still_there = server.s3.object(&id).is_some();
    let later = purge_files(&server.store, &server.storage, now() + LINK_LAPSED)
        .await
        .unwrap();

    assert_eq!(early, 0);
    assert!(still_there);
    assert_eq!(later, 1);
    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn the_purge_deletes_a_file_nobody_downloaded_before_it_expired() {
    let server = FileServer::start().await;
    let id = server.share().await;

    let purged = purge_files(&server.store, &server.storage, now() + ONE_DAY_LATER)
        .await
        .unwrap();
    let (status, _) = server.download(&id).await;

    assert_eq!(purged, 1);
    assert_eq!(server.s3.object(&id), None);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_link_page_of_a_file_offers_a_download_from_the_bucket() {
    let server = FileServer::start().await;
    let id = server.share().await;

    let request = Request::get(format!("/s/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    let page = response.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8(page.to_vec()).unwrap();

    assert!(page.contains(r#"id="download-button""#));
    assert!(!page.contains(r#"id="reveal-button""#));
    assert!(csp.contains(&format!("connect-src 'self' {}", server.s3.endpoint)));
}

#[tokio::test]
async fn an_administrator_deletes_a_file_share_by_its_id() {
    let server = FileServer::start().await;
    let id = server.share().await;
    let token = server.provider.access_token(CAROL);

    let (deleted, _) = server
        .send(
            Method::DELETE,
            &format!("/api/secrets/{id}"),
            Some(&token),
            b"",
        )
        .await;
    let (status, _) = server.download(&id).await;
    let purged = purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();

    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(purged, 1);
    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn a_visitor_is_offered_to_share_a_file_of_ten_mebibytes_at_most() {
    let server = FileServer::start().await;
    let token = server.provider.access_token(ALICE);

    let (_, as_member) = server.send(Method::GET, "/", Some(&token), b"").await;
    let (_, as_visitor) = server.send(Method::GET, "/", None, b"").await;

    assert!(
        String::from_utf8(as_member)
            .unwrap()
            .contains(r#"data-max="5368709120""#)
    );
    assert!(
        String::from_utf8(as_visitor)
            .unwrap()
            .contains(r#"data-max="10485760""#)
    );
}

#[tokio::test]
async fn the_link_page_of_a_used_up_file_still_reads_as_a_file() {
    let server = FileServer::start().await;
    let id = server.share().await;
    for _ in 0..3 {
        server.download(&id).await;
    }

    let (_, page) = server
        .send(Method::GET, &format!("/s/{id}"), None, b"")
        .await;

    assert!(
        String::from_utf8(page)
            .unwrap()
            .contains(r#"id="download-button""#)
    );
}

#[tokio::test]
async fn a_file_still_uploading_cannot_be_downloaded() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    server.put_part(&id, &token, 1, CONTENT).await;

    let (status, _) = server.download(&id).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_the_holder_of_the_upload_token_adds_parts() {
    let server = FileServer::start().await;
    let (id, _) = server.start_upload().await;

    let (guessed, _) = server.part_url(&id, "not-the-token", 1).await;
    let (status, _) = server
        .send(Method::POST, &format!("/api/files/{id}/parts/1"), None, b"")
        .await;

    assert_eq!(guessed, StatusCode::NOT_FOUND);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_part_sent_again_after_a_cut_replaces_the_broken_attempt() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    let (first, second) = CONTENT.split_at(PART_BYTES);

    server.put_part(&id, &token, 1, b"cut short").await;
    server.put_part(&id, &token, 1, first).await;
    server.put_part(&id, &token, 2, second).await;
    let completed = server.complete(&id, &token, 2).await;

    assert_eq!(completed, StatusCode::NO_CONTENT);
    assert_eq!(server.s3.object(&id).as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn an_upload_with_a_missing_part_is_not_completed() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    let (first, second) = CONTENT.split_at(PART_BYTES);
    server.put_part(&id, &token, 1, first).await;

    let early = server.complete(&id, &token, 2).await;
    server.put_part(&id, &token, 2, second).await;
    let completed = server.complete(&id, &token, 2).await;

    assert_eq!(early, StatusCode::CONFLICT);
    assert_eq!(completed, StatusCode::NO_CONTENT);
    assert_eq!(server.s3.object(&id).as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn a_file_over_five_gibibytes_is_refused_by_the_server_and_discarded() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    server.put_part(&id, &token, 1, CONTENT).await;
    server.put_part(&id, &token, 2, CONTENT).await;
    server.s3.report_every_part_as(2_700_000_000);

    let completed = server.complete(&id, &token, 2).await;
    let (status, _) = server.download(&id).await;
    purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();

    assert_eq!(completed, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.pending_uploads(), 0);
    assert_eq!(server.s3.object(&id), None);
}

#[tokio::test]
async fn a_file_of_five_gibibytes_is_accepted() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    server.put_part(&id, &token, 1, CONTENT).await;
    server.put_part(&id, &token, 2, CONTENT).await;
    server.s3.report_every_part_as(5 * 1024 * 1024 * 1024 / 2);

    let completed = server.complete(&id, &token, 2).await;

    assert_eq!(completed, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn part_numbers_stay_within_what_the_bucket_accepts() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;

    let (zero, _) = server.part_url(&id, &token, 0).await;
    let (last, _) = server.part_url(&id, &token, 1_000).await;
    let (beyond, _) = server.part_url(&id, &token, 1_001).await;

    assert_eq!(zero, StatusCode::BAD_REQUEST);
    assert_eq!(last, StatusCode::OK);
    assert_eq!(beyond, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_purge_abandons_an_upload_left_unfinished_when_the_share_expires() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    server.put_part(&id, &token, 1, CONTENT).await;

    let early = purge_files(&server.store, &server.storage, now())
        .await
        .unwrap();
    let later = purge_files(&server.store, &server.storage, now() + ONE_DAY_LATER)
        .await
        .unwrap();
    let (status, _) = server.part_url(&id, &token, 2).await;

    assert_eq!(early, 0);
    assert_eq!(later, 1);
    assert_eq!(server.s3.pending_uploads(), 0);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_link_page_gives_the_file_size_to_choose_how_to_decrypt() {
    let server = FileServer::start().await;
    let id = server.share().await;

    let (_, page) = server
        .send(Method::GET, &format!("/s/{id}"), None, b"")
        .await;

    assert!(
        String::from_utf8(page)
            .unwrap()
            .contains(&format!(r#"data-size="{}""#, CONTENT.len()))
    );
}

#[tokio::test]
async fn a_file_shared_before_large_files_existed_can_still_be_downloaded() {
    let dir = TempDir::new().unwrap();
    let before = rusqlite::Connection::open(dir.path().join("pli.db")).unwrap();
    before
        .execute_batch(
            "CREATE TABLE files (
                 id TEXT PRIMARY KEY,
                 name BLOB NOT NULL,
                 expires_at INTEGER NOT NULL,
                 downloads_left INTEGER NOT NULL,
                 released_until INTEGER NOT NULL
             ) STRICT;",
        )
        .unwrap();
    before
        .execute(
            "INSERT INTO files VALUES ('0ld', ?1, ?2, 3, 0)",
            rusqlite::params![NAME, now() + ONE_DAY_LATER],
        )
        .unwrap();
    drop(before);
    Store::open(&dir.path().join("pli.db")).unwrap();

    let server = FileServer::start_in(dir).await;
    let (status, download) = server.download("0ld").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(download["left"], 2);
}

#[tokio::test]
async fn completing_again_after_a_lost_answer_still_succeeds() {
    let server = FileServer::start().await;
    let (id, token) = server.start_upload().await;
    server.put_part(&id, &token, 1, CONTENT).await;

    let first = server.complete(&id, &token, 1).await;
    let again = server.complete(&id, &token, 1).await;
    let (part, _) = server.part_url(&id, &token, 2).await;

    assert_eq!(first, StatusCode::NO_CONTENT);
    assert_eq!(again, StatusCode::NO_CONTENT);
    assert_eq!(part, StatusCode::NOT_FOUND);
    assert_eq!(server.s3.object(&id).as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn an_anonymous_file_can_be_downloaded_only_once() {
    let server = FileServer::anonymous().await;
    let id = server.share_anonymously().await;

    let (first, download) = server.download(&id).await;
    let (second, _) = server.download(&id).await;

    assert_eq!(first, StatusCode::OK);
    assert_eq!(download["left"], 0);
    assert_eq!(second, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_anonymous_file_is_limited_to_ten_mebibytes() {
    let server = FileServer::anonymous().await;

    let (largest, _) = server
        .create_anonymously("expires=1h&size=10485760", VISITOR)
        .await;
    let (beyond, _) = server
        .create_anonymously("expires=1h&size=11534336", VISITOR)
        .await;

    assert_eq!(largest, StatusCode::CREATED);
    assert_eq!(beyond, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn an_anonymous_file_expires_within_a_day() {
    let server = FileServer::anonymous().await;

    let (day, _) = server
        .create_anonymously("expires=1d&size=100", VISITOR)
        .await;
    let (week, _) = server
        .create_anonymously("expires=1w&size=100", VISITOR)
        .await;

    assert_eq!(day, StatusCode::CREATED);
    assert_eq!(week, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_anonymous_file_must_announce_its_size() {
    let server = FileServer::anonymous().await;

    let (status, _) = server.create_anonymously("expires=1h", VISITOR).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_address_may_send_a_hundred_megabytes_of_anonymous_files_per_hour() {
    let server = FileServer::anonymous().await;
    let ten_megabytes = "expires=1h&size=10000000";

    for _ in 0..10 {
        let (status, _) = server.create_anonymously(ten_megabytes, VISITOR).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (eleventh, _) = server.create_anonymously(ten_megabytes, VISITOR).await;
    let (elsewhere, _) = server
        .create_anonymously(ten_megabytes, "198.51.100.4")
        .await;

    assert_eq!(eleventh, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(elsewhere, StatusCode::CREATED);
}

#[tokio::test]
async fn anonymous_storage_stops_at_two_gibibytes_without_blocking_the_team() {
    let server = FileServer::anonymous().await;
    let ten_megabytes = "expires=1h&size=10000000";
    for n in 0..214 {
        let address = format!("198.51.100.{}", n / 10);
        let (status, _) = server.create_anonymously(ten_megabytes, &address).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let (full, _) = server.create_anonymously(ten_megabytes, "192.0.2.1").await;
    let (team, _) = server.create_as(ALICE).await;
    purge_files(&server.store, &server.storage, now() + ONE_DAY_LATER)
        .await
        .unwrap();
    let (freed, _) = server.create_anonymously(ten_megabytes, "192.0.2.2").await;

    assert_eq!(full, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(team, StatusCode::CREATED);
    assert_eq!(freed, StatusCode::CREATED);
}

#[tokio::test]
async fn an_anonymous_file_goes_up_in_one_part_of_the_announced_size() {
    let server = FileServer::anonymous().await;
    let (_, created) = server
        .create_anonymously("expires=1h&size=4096", VISITOR)
        .await;
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();

    let (first, url) = server.part_url(id, token, 1).await;
    let (second, _) = server.part_url(id, token, 2).await;

    assert_eq!(first, StatusCode::OK);
    assert!(url.contains("X-Amz-SignedHeaders=content-length%3Bhost"));
    assert_eq!(second, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_anonymous_file_larger_than_announced_is_refused_and_discarded() {
    let server = FileServer::anonymous().await;
    let (_, created) = server
        .create_anonymously("expires=1h&size=10", VISITOR)
        .await;
    let id = created["id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();
    server.put_part(id, token, 1, CONTENT).await;

    let completed = server.complete(id, token, 1).await;
    let (status, _) = server.download(id).await;

    assert_eq!(completed, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_link_page_of_an_anonymous_file_says_it_was_sent_anonymously() {
    let server = FileServer::anonymous().await;
    let anonymous = server.share_anonymously().await;
    let team = server.share().await;

    let (_, anonymous_page) = server
        .send(Method::GET, &format!("/s/{anonymous}"), None, b"")
        .await;
    let (_, team_page) = server
        .send(Method::GET, &format!("/s/{team}"), None, b"")
        .await;

    assert!(contains_anonymous_mention(&anonymous_page));
    assert!(!contains_anonymous_mention(&team_page));
}

fn contains_anonymous_mention(page: &[u8]) -> bool {
    String::from_utf8_lossy(page).contains("envoyé anonymement")
}

#[tokio::test]
async fn an_anonymous_file_never_sent_gives_its_space_back_once_its_upload_link_lapses() {
    let small = Anonymous {
        client_ip_header: Some("x-forwarded-for".to_string()),
        stored_bytes: 100,
        ..Anonymous::default()
    };
    let server = FileServer::start_with(TempDir::new().unwrap(), small).await;
    server
        .create_anonymously("expires=1d&size=100", VISITOR)
        .await;

    let (full, _) = server
        .create_anonymously("expires=1d&size=100", "192.0.2.1")
        .await;
    purge_files(&server.store, &server.storage, now() + UPLOAD_LINK_LAPSED)
        .await
        .unwrap();
    let (freed, _) = server
        .create_anonymously("expires=1d&size=100", "192.0.2.2")
        .await;

    assert_eq!(full, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(freed, StatusCode::CREATED);
    assert_eq!(server.s3.pending_uploads(), 1);
}

#[tokio::test]
async fn an_anonymous_file_sent_in_time_outlives_its_upload_link() {
    let server = FileServer::anonymous().await;
    let id = server.share_anonymously().await;

    purge_files(&server.store, &server.storage, now() + UPLOAD_LINK_LAPSED)
        .await
        .unwrap();
    let (status, _) = server.download(&id).await;

    assert_eq!(status, StatusCode::OK);
}
