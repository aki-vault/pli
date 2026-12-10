#![allow(dead_code)]

use crate::provider::{ADMIN_GROUP, Account, CLIENT_ID, Provider, TEAM_GROUP};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use openidconnect::url::Url;
use pli_server::{Anonymous, Mailer, Metrics, Oidc, OidcConfig, Site, Store, app, metrics_app};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

pub const SESSION_COOKIE: &str = "__Host-pli_session";
pub const LOGIN_COOKIE: &str = "__Host-pli_login";
pub const AGE_FILE: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nCIPHERTEXT-MARKER-51b0e2";

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("response without {name}"))
            .to_str()
            .unwrap()
    }

    pub fn set_cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(|value| value.split(';').next().unwrap().to_string())
            .find(|pair| pair.starts_with(&format!("{name}=")) && pair.len() > name.len() + 1)
    }
}

pub struct TeamServer {
    pub _dir: TempDir,
    pub store: Store,
    pub metrics: Arc<Metrics>,
    pub app: Router,
    pub provider: Provider,
    pub rescue: pli_crypto::Identity,
}

impl TeamServer {
    pub async fn start() -> Self {
        Self::start_with(None, Anonymous::default()).await
    }

    pub async fn start_with(mailer: Option<Mailer>, anonymous: Anonymous) -> Self {
        let provider = Provider::start().await;
        let dir = TempDir::new().unwrap();
        let rescue = pli_crypto::generate_identity();
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let oidc = Oidc::discover(OidcConfig {
            issuer: provider.url.clone(),
            client_id: CLIENT_ID.to_string(),
            client_secret: Some("client-secret".to_string()),
            public_url: "https://vault.example".to_string(),
            group: TEAM_GROUP.to_string(),
            admin_group: Some(ADMIN_GROUP.to_string()),
            rescue_key: rescue.public.clone(),
        })
        .await
        .unwrap();
        let metrics = Arc::new(Metrics::default());
        let app = app(
            store.clone(),
            dir.path(),
            Site::default(),
            Some(oidc),
            mailer,
            anonymous,
            metrics.clone(),
            None,
        );
        TeamServer {
            _dir: dir,
            store,
            metrics,
            app,
            provider,
            rescue,
        }
    }

    pub async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let request = headers
            .iter()
            .fold(
                Request::builder().method(method).uri(uri),
                |request, (name, value)| request.header(*name, *value),
            )
            .body(Body::from(body.to_vec()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    pub async fn log_in(&self, account: Account) -> Reply {
        self.log_in_with(|location| self.provider.authorize(location, account))
            .await
    }

    pub async fn log_in_with(&self, code_for: impl FnOnce(&Url) -> String) -> Reply {
        let login = self.send(Method::GET, "/auth/login", &[], b"").await;
        assert_eq!(login.status, StatusCode::SEE_OTHER);
        let location = Url::parse(login.header("location")).unwrap();
        let state = location
            .query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1
            .into_owned();
        let code = code_for(&location);
        let cookie = login.cookie(LOGIN_COOKIE).expect("login state cookie");
        self.send(
            Method::GET,
            &format!("/auth/callback?code={code}&state={state}"),
            &[("cookie", &cookie)],
            b"",
        )
        .await
    }

    pub async fn session(&self, account: Account) -> String {
        self.log_in(account)
            .await
            .cookie(SESSION_COOKIE)
            .expect("member session cookie")
    }

    pub async fn create_anonymously(&self) -> String {
        let created = self
            .send(Method::POST, "/api/secrets?expires=1h", &[], AGE_FILE)
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
        created.body
    }

    pub async fn delete_as(&self, credentials: (&str, &str), id: &str) -> StatusCode {
        self.send(
            Method::DELETE,
            &format!("/api/secrets/{id}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            b"",
        )
        .await
        .status
    }

    pub async fn reveal(&self, id: &str) -> StatusCode {
        self.send(Method::POST, &format!("/api/secrets/{id}/reveal"), &[], b"")
            .await
            .status
    }

    pub async fn scrape(&self) -> Reply {
        let request = Request::get("/metrics").body(Body::empty()).unwrap();
        let response = metrics_app(self.metrics.clone())
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    pub async fn put_key(&self, credentials: (&str, &str), query: &str, key: &str) -> StatusCode {
        self.send(
            Method::PUT,
            &format!("/api/key{query}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            key.as_bytes(),
        )
        .await
        .status
    }

    pub async fn create_as(&self, credentials: (&str, &str), expires: &str) -> Reply {
        self.send(
            Method::POST,
            &format!("/api/secrets?expires={expires}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            AGE_FILE,
        )
        .await
    }
}
