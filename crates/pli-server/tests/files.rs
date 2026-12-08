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
const UPLOAD_LAPSED: i64 = 15 * 60 + 1;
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
        let provider = Provider::start().await;
        let s3 = FakeS3::start().await;
        let dir = TempDir::new().unwrap();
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

    async fn share(&self) -> String {
        let (status, created) = self.create_as(ALICE).await;
        assert_eq!(status, StatusCode::CREATED);
        let upload = created["upload"].as_str().unwrap();
        let stored = reqwest::Client::new()
            .put(upload)
            .body(CONTENT)
            .send()
            .await
            .unwrap();
        assert!(stored.status().is_success());
        created["id"].as_str().unwrap().to_string()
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
    let purged = purge_files(&server.store, &server.storage, now() + UPLOAD_LAPSED)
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
