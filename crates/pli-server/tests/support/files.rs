#![allow(dead_code)]

use crate::provider::{ADMIN_GROUP, ALICE, Account, CLIENT_ID, Provider, TEAM_GROUP};
use crate::s3::{BUCKET, FakeS3};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use pli_server::{Anonymous, Oidc, OidcConfig, Site, Storage, StorageConfig, Store, app};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

pub const NAME: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nENCRYPTED-NAME-4e1c";
pub const CONTENT: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nFILE-BYTES-90d2";
pub const PART_BYTES: usize = 20;
pub const VISITOR: &str = "203.0.113.7";

pub struct FileServer {
    pub _dir: TempDir,
    pub store: Store,
    pub app: Router,
    pub provider: Provider,
    pub s3: FakeS3,
    pub storage: Storage,
}

impl FileServer {
    pub async fn start() -> Self {
        Self::start_in(TempDir::new().unwrap()).await
    }

    pub async fn start_in(dir: TempDir) -> Self {
        Self::start_with(dir, Anonymous::default()).await
    }

    pub async fn anonymous() -> Self {
        let anonymous = Anonymous {
            client_ip_header: Some("x-forwarded-for".to_string()),
            ..Anonymous::default()
        };
        Self::start_with(TempDir::new().unwrap(), anonymous).await
    }

    pub async fn start_with(dir: TempDir, anonymous: Anonymous) -> Self {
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
            rescue_key: pli_crypto::generate_identity().public,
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
            anonymous,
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

    pub async fn send(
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

    pub async fn create_request(&self, token: &str, label: &str) -> (StatusCode, Vec<u8>) {
        let request = Request::post("/api/requests?expires=1d")
            .header("authorization", format!("Bearer {token}"))
            .header("pli-label", label)
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    pub async fn create_anonymously(&self, query: &str, address: &str) -> (StatusCode, Value) {
        let request = Request::post(format!("/api/files?{query}"))
            .header("x-forwarded-for", address)
            .body(Body::from(NAME))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    pub async fn share_anonymously(&self) -> String {
        let query = format!("expires=1d&size={}", CONTENT.len());
        let (status, created) = self.create_anonymously(&query, VISITOR).await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().unwrap();
        let token = created["token"].as_str().unwrap();
        self.put_part(id, token, 1, CONTENT).await;
        assert_eq!(self.complete(id, token, 1).await, StatusCode::NO_CONTENT);
        id.to_string()
    }

    pub async fn create_as(&self, account: Account) -> (StatusCode, Value) {
        let token = self.provider.access_token(account);
        let (status, body) = self
            .send(Method::POST, "/api/files?expires=1d", Some(&token), NAME)
            .await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    pub async fn send_upload(&self, uri: &str, token: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
        let request = Request::post(uri)
            .header("pli-upload", token)
            .body(Body::from(body.to_vec()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    pub async fn start_upload(&self) -> (String, String) {
        let (status, created) = self.create_as(ALICE).await;
        assert_eq!(status, StatusCode::CREATED);
        (
            created["id"].as_str().unwrap().to_string(),
            created["token"].as_str().unwrap().to_string(),
        )
    }

    pub async fn part_url(&self, id: &str, token: &str, number: u32) -> (StatusCode, String) {
        self.part_url_at(&format!("/api/files/{id}/parts/{number}"), token)
            .await
    }

    pub async fn part_url_at(&self, uri: &str, token: &str) -> (StatusCode, String) {
        let (status, url) = self.send_upload(uri, token, b"").await;
        (status, String::from_utf8(url).unwrap())
    }

    pub async fn put_part(&self, id: &str, token: &str, number: u32, bytes: &[u8]) {
        self.put_part_at(&format!("/api/files/{id}/parts/{number}"), token, bytes)
            .await
    }

    pub async fn put_part_at(&self, uri: &str, token: &str, bytes: &[u8]) {
        let (status, url) = self.part_url_at(uri, token).await;
        assert_eq!(status, StatusCode::OK);
        let stored = reqwest::Client::new()
            .put(url)
            .body(bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert!(stored.status().is_success());
    }

    pub async fn complete(&self, id: &str, token: &str, parts: usize) -> StatusCode {
        self.complete_at(&format!("/api/files/{id}"), token, parts)
            .await
    }

    pub async fn complete_at(&self, base: &str, token: &str, parts: usize) -> StatusCode {
        self.send_upload(
            &format!("{base}/complete"),
            token,
            parts.to_string().as_bytes(),
        )
        .await
        .0
    }

    pub async fn share(&self) -> String {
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

    pub async fn download(&self, id: &str) -> (StatusCode, Value) {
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

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
