#[path = "support/provider.rs"]
mod provider;
#[path = "support/s3.rs"]
mod s3;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use pli_server::{
    Anonymous, Oidc, OidcConfig, Site, Storage, StorageConfig, Store, app, now, purge_files,
};
use provider::{ADMIN_GROUP, ALICE, Account, BOB, CAROL, CLIENT_ID, Provider, TEAM_GROUP};
use s3::{BUCKET, FakeS3};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

const NAME: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nENCRYPTED-NAME-4e1c";
const CONTENT: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nFILE-BYTES-90d2";
const LINK_LAPSED: i64 = 61;
const PART_BYTES: usize = 20;
const ONE_DAY_LATER: i64 = 86_401;

struct FileServer {
    _dir: TempDir,
    store: Store,
    app: Router,
    provider: Provider,
    s3: FakeS3,
    storage: Storage,
}

impl FileServer {
    async fn start() -> Self {
        Self::start_in(TempDir::new().unwrap()).await
    }

    async fn start_in(dir: TempDir) -> Self {
        let provider = Provider::start().await;
        let s3 = FakeS3::start().await;
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let oidc = Oidc::discover(OidcConfig {
            issuer: provider.url.clone(),
            client_id: CLIENT_ID.to_string(),
            client_secret: Some("client-secret".to_string()),
            public_url: "https://vault.example".to_string(),
            group: TEAM_GROUP.to_string(),
            admin_group: Some(ADMIN_GROUP.to_string()),
        })
        .await
        .unwrap();
        let storage = Storage::new(StorageConfig {
            endpoint: s3.endpoint.clone(),
            bucket: BUCKET.to_string(),
            region: "us-east-1".to_string(),
            access_key: "pli".to_string(),
            secret_key: "pli-secret".to_string(),
        })
        .unwrap();
        let app = app(
            store.clone(),
            dir.path(),
            Site::default(),
            Some(oidc),
            None,
            Anonymous::default(),
            Default::default(),
            Some(storage.clone()),
        );
        FileServer {
            _dir: dir,
            store,
            app,
            provider,
            s3,
            storage,
        }
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        body: &[u8],
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder().method(method).uri(uri);
        let request = match bearer {
            Some(token) => request.header("authorization", format!("Bearer {token}")),
            None => request,
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_vec())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    async fn create_as(&self, account: Account) -> (StatusCode, Value) {
        let token = self.provider.access_token(account);
        let (status, body) = self
            .send(Method::POST, "/api/files?expires=1d", Some(&token), NAME)
            .await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn send_upload(&self, uri: &str, token: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
        let request = Request::post(uri)
            .header("pli-upload", token)
            .body(Body::from(body.to_vec()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    async fn start_upload(&self) -> (String, String) {
        let (status, created) = self.create_as(ALICE).await;
        assert_eq!(status, StatusCode::CREATED);
        (
            created["id"].as_str().unwrap().to_string(),
            created["token"].as_str().unwrap().to_string(),
        )
    }

    async fn part_url(&self, id: &str, token: &str, number: u32) -> (StatusCode, String) {
        let (status, url) = self
            .send_upload(&format!("/api/files/{id}/parts/{number}"), token, b"")
            .await;
        (status, String::from_utf8(url).unwrap())
    }

    async fn put_part(&self, id: &str, token: &str, number: u32, bytes: &[u8]) {
        let (status, url) = self.part_url(id, token, number).await;
        assert_eq!(status, StatusCode::OK);
        let stored = reqwest::Client::new()
            .put(url)
            .body(bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert!(stored.status().is_success());
    }

    async fn complete(&self, id: &str, token: &str, parts: usize) -> StatusCode {
        self.send_upload(
            &format!("/api/files/{id}/complete"),
            token,
            parts.to_string().as_bytes(),
        )
        .await
        .0
    }

    async fn share(&self) -> String {
        let (id, token) = self.start_upload().await;
        for (number, part) in (1..).zip(CONTENT.chunks(PART_BYTES)) {
            self.put_part(&id, &token, number, part).await;
        }
        assert_eq!(
            self.complete(&id, &token, CONTENT.chunks(PART_BYTES).count())
                .await,
            StatusCode::NO_CONTENT
        );
        id
    }

    async fn download(&self, id: &str) -> (StatusCode, Value) {
        let (status, body) = self
            .send(
                Method::POST,
                &format!("/api/files/{id}/download"),
                None,
                b"",
            )
            .await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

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
async fn sharing_a_file_is_reserved_to_the_team() {
    let server = FileServer::start().await;

    let (status, _) = server
        .send(Method::POST, "/api/files?expires=1d", None, NAME)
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
async fn only_a_member_is_offered_to_share_a_file() {
    let server = FileServer::start().await;
    let token = server.provider.access_token(ALICE);

    let (_, as_member) = server.send(Method::GET, "/", Some(&token), b"").await;
    let (_, as_visitor) = server.send(Method::GET, "/", None, b"").await;

    assert!(
        String::from_utf8(as_member)
            .unwrap()
            .contains(r#"id="file""#)
    );
    assert!(
        !String::from_utf8(as_visitor)
            .unwrap()
            .contains(r#"id="file""#)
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
