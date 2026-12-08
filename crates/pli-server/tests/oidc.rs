#[path = "support/smtp.rs"]
mod smtp;

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreRsaPrivateSigningKey,
};
use openidconnect::url::Url;
use openidconnect::{
    Audience, EmptyAdditionalClaims, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use pli_server::{
    Anonymous, Language, Mailer, Metrics, Oidc, OidcConfig, ShareStatus, Site, Store, app,
    metrics_app,
};
use serde_json::json;
use smtp::Inbox;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tower::ServiceExt;

const AGE_FILE: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nCIPHERTEXT-MARKER-51b0e2";
const CLIENT_ID: &str = "pli";
const TEAM_GROUP: &str = "pli-equipe";
const ADMIN_GROUP: &str = "pli-admin";
const SIGNING_KEY: &str = include_str!("fixtures/oidc-signing-key.pem");
const WRONG_TOKEN: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const VERIFIER: &str = "82ceb16139531c80b98014e8107c88f2e42c386c8899f20ee9475b8c4994bd39";
const MAX_FAILURES: usize = 5;
const ANONYMOUS_PER_HOUR: usize = 20;
const ONE_WEEK_LATER: i64 = 604_801;

#[derive(Clone, Copy)]
struct Account {
    sub: &'static str,
    email: &'static str,
    groups: &'static [&'static str],
}

const ALICE: Account = Account {
    sub: "alice",
    email: "alice@inrage.example",
    groups: &["staff", TEAM_GROUP],
};

const BOB: Account = Account {
    sub: "bob",
    email: "bob@inrage.example",
    groups: &[TEAM_GROUP],
};

const CAROL: Account = Account {
    sub: "carol",
    email: "carol@inrage.example",
    groups: &[TEAM_GROUP, ADMIN_GROUP],
};

const CLIENT: Account = Account {
    sub: "client",
    email: "client@example.org",
    groups: &["staff"],
};

const OUTAGE_TOKEN: &str = "outage";

struct Grant {
    account: Account,
    nonce: String,
    challenge: String,
}

#[derive(Default)]
struct Ledger {
    codes: HashMap<String, Grant>,
    tokens: HashMap<String, Account>,
    issued: u32,
}

#[derive(Clone)]
struct Provider {
    url: String,
    key: Arc<CoreRsaPrivateSigningKey>,
    ledger: Arc<Mutex<Ledger>>,
}

impl Provider {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = Provider {
            url: format!("http://{}", listener.local_addr().unwrap()),
            key: Arc::new(CoreRsaPrivateSigningKey::from_pem(SIGNING_KEY, None).unwrap()),
            ledger: Arc::default(),
        };
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        provider
    }

    fn authorize(&self, location: &Url, account: Account) -> String {
        let param = |name: &str| {
            location
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
                .unwrap_or_else(|| panic!("authorization request without {name}"))
        };
        assert_eq!(param("code_challenge_method"), "S256");
        let mut ledger = self.ledger.lock().unwrap();
        ledger.issued += 1;
        let code = format!("code-{}", ledger.issued);
        let grant = Grant {
            account,
            nonce: param("nonce"),
            challenge: param("code_challenge"),
        };
        ledger.codes.insert(code.clone(), grant);
        code
    }

    fn access_token(&self, account: Account) -> String {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.issued += 1;
        let token = format!("token-{}", ledger.issued);
        ledger.tokens.insert(token.clone(), account);
        token
    }
}

async fn discovery(State(provider): State<Provider>) -> Json<serde_json::Value> {
    let url = &provider.url;
    Json(json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
        "userinfo_endpoint": format!("{url}/userinfo"),
        "jwks_uri": format!("{url}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn jwks(State(provider): State<Provider>) -> Json<CoreJsonWebKeySet> {
    Json(CoreJsonWebKeySet::new(vec![
        provider.key.as_verification_key(),
    ]))
}

async fn token(
    State(provider): State<Provider>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let invalid_grant = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        )
    };
    let grant = provider
        .ledger
        .lock()
        .unwrap()
        .codes
        .remove(&form["code"])
        .ok_or_else(invalid_grant)?;
    let verifier = PkceCodeVerifier::new(form["code_verifier"].clone());
    if PkceCodeChallenge::from_code_verifier_sha256(&verifier).as_str() != grant.challenge {
        return Err(invalid_grant());
    }
    let now = chrono::Utc::now();
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(provider.url.clone()).unwrap(),
        vec![Audience::new(CLIENT_ID.to_string())],
        now + chrono::Duration::hours(1),
        now,
        StandardClaims::new(SubjectIdentifier::new(grant.account.sub.to_string())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(grant.nonce)));
    let id_token = CoreIdToken::new(
        claims,
        provider.key.as_ref(),
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap();
    Ok(Json(json!({
        "access_token": provider.access_token(grant.account),
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token.to_string(),
    })))
}

async fn userinfo(
    State(provider): State<Provider>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if token == OUTAGE_TOKEN {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let account = *provider
        .ledger
        .lock()
        .unwrap()
        .tokens
        .get(token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(Json(
        json!({ "sub": account.sub, "email": account.email, "groups": account.groups }),
    ))
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("response without {name}"))
            .to_str()
            .unwrap()
    }

    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(|value| value.split(';').next().unwrap().to_string())
            .find(|pair| pair.starts_with(&format!("{name}=")) && pair.len() > name.len() + 1)
    }
}

struct TeamServer {
    _dir: TempDir,
    store: Store,
    metrics: Arc<Metrics>,
    app: Router,
    provider: Provider,
}

impl TeamServer {
    async fn start() -> Self {
        Self::start_with(None, Anonymous::default()).await
    }

    async fn start_with(mailer: Option<Mailer>, anonymous: Anonymous) -> Self {
        let provider = Provider::start().await;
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
        let metrics = Arc::new(Metrics::default());
        let app = app(
            store.clone(),
            dir.path(),
            Site::default(),
            Some(oidc),
            mailer,
            anonymous,
            metrics.clone(),
        );
        TeamServer {
            _dir: dir,
            store,
            metrics,
            app,
            provider,
        }
    }

    async fn send(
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

    async fn log_in(&self, account: Account) -> Reply {
        self.log_in_with(|location| self.provider.authorize(location, account))
            .await
    }

    async fn log_in_with(&self, code_for: impl FnOnce(&Url) -> String) -> Reply {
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
        let cookie = login.cookie("pli_login").expect("login state cookie");
        self.send(
            Method::GET,
            &format!("/auth/callback?code={code}&state={state}"),
            &[("cookie", &cookie)],
            b"",
        )
        .await
    }

    async fn session(&self, account: Account) -> String {
        self.log_in(account)
            .await
            .cookie("pli_session")
            .expect("member session cookie")
    }

    async fn create_anonymously(&self) -> String {
        let created = self
            .send(Method::POST, "/api/secrets?expires=1h", &[], AGE_FILE)
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
        created.body
    }

    async fn delete_as(&self, credentials: (&str, &str), id: &str) -> StatusCode {
        self.send(
            Method::DELETE,
            &format!("/api/secrets/{id}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            b"",
        )
        .await
        .status
    }

    async fn reveal(&self, id: &str) -> StatusCode {
        self.send(Method::POST, &format!("/api/secrets/{id}/reveal"), &[], b"")
            .await
            .status
    }

    async fn scrape(&self) -> Reply {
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

    async fn create_as(&self, credentials: (&str, &str), expires: &str) -> Reply {
        self.send(
            Method::POST,
            &format!("/api/secrets?expires={expires}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            AGE_FILE,
        )
        .await
    }
}

#[tokio::test]
async fn a_team_member_who_logs_in_can_keep_a_secret_for_a_week() {
    let server = TeamServer::start().await;

    let session = server.session(ALICE).await;
    let created = server.create_as(("cookie", &session), "1w").await;

    assert_eq!(created.status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_account_outside_the_team_group_stays_anonymous() {
    let server = TeamServer::start().await;

    let callback = server.log_in(CLIENT).await;
    let created = server
        .create_as(("cookie", "pli_session=forged"), "1w")
        .await;

    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    assert_eq!(callback.cookie("pli_session"), None);
    assert_eq!(created.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_api_takes_an_oidc_access_token_as_a_bearer() {
    let server = TeamServer::start().await;
    let member = format!("Bearer {}", server.provider.access_token(ALICE));
    let outsider = format!("Bearer {}", server.provider.access_token(CLIENT));

    let as_member = server.create_as(("authorization", &member), "1w").await;
    let as_outsider = server.create_as(("authorization", &outsider), "1w").await;
    let unknown = server
        .create_as(("authorization", "Bearer revoked"), "1h")
        .await;

    assert_eq!(as_member.status, StatusCode::CREATED);
    assert_eq!(as_outsider.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_provider_outage_is_not_mistaken_for_a_refused_bearer() {
    let server = TeamServer::start().await;
    let bearer = format!("Bearer {OUTAGE_TOKEN}");

    let created = server.create_as(("authorization", &bearer), "1h").await;

    assert_eq!(created.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_session_cookie_sent_from_another_site_does_not_act_as_the_member() {
    let server = TeamServer::start().await;
    let session = server.session(ALICE).await;

    let created = server
        .send(
            Method::POST,
            "/api/secrets?expires=1w",
            &[("cookie", &session), ("sec-fetch-site", "same-site")],
            AGE_FILE,
        )
        .await;

    assert_eq!(created.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_login_callback_whose_state_does_not_match_is_refused() {
    let server = TeamServer::start().await;
    let login = server.send(Method::GET, "/auth/login", &[], b"").await;
    let cookie = login.cookie("pli_login").unwrap();

    let callback = server
        .send(
            Method::GET,
            "/auth/callback?code=code-1&state=forged",
            &[("cookie", &cookie)],
            b"",
        )
        .await;

    assert_eq!(callback.status, StatusCode::BAD_REQUEST);
    assert_eq!(callback.cookie("pli_session"), None);
}

#[tokio::test]
async fn a_login_callback_with_a_code_the_provider_refuses_is_refused() {
    let server = TeamServer::start().await;

    let callback = server.log_in_with(|_| "never-issued".to_string()).await;

    assert_eq!(callback.status, StatusCode::BAD_REQUEST);
    assert_eq!(callback.cookie("pli_session"), None);
}

#[tokio::test]
async fn a_member_sees_only_their_own_shares() {
    let server = TeamServer::start().await;
    let alice = server.session(ALICE).await;
    let bob = server.session(BOB).await;
    let mine = server.create_as(("cookie", &alice), "1w").await.body;
    let theirs = server.create_as(("cookie", &bob), "1d").await.body;

    let dashboard = server
        .send(Method::GET, "/shares", &[("cookie", &alice)], b"")
        .await;

    assert_eq!(dashboard.status, StatusCode::OK);
    assert!(dashboard.body.contains(&mine));
    assert!(!dashboard.body.contains(&theirs));
}

#[tokio::test]
async fn the_journal_tells_what_happened_without_content_or_key() {
    let server = TeamServer::start().await;
    let alice = server.session(ALICE).await;
    let credentials = [
        ("cookie", alice.as_str()),
        ("sec-fetch-site", "same-origin"),
    ];
    let read = server.create_as(("cookie", &alice), "1h").await.body;
    let protected = server
        .send(
            Method::POST,
            "/api/secrets?expires=1d",
            &[credentials[0], credentials[1], ("pli-verifier", VERIFIER)],
            AGE_FILE,
        )
        .await
        .body;
    let waiting = server.create_as(("cookie", &alice), "1w").await.body;
    server
        .send(
            Method::POST,
            &format!("/api/secrets/{read}/reveal"),
            &[],
            b"",
        )
        .await;
    for _ in 0..MAX_FAILURES {
        server
            .send(
                Method::POST,
                &format!("/api/secrets/{protected}/reveal"),
                &[],
                WRONG_TOKEN.as_bytes(),
            )
            .await;
    }

    let dashboard = server
        .send(Method::GET, "/shares", &[("cookie", &alice)], b"")
        .await
        .body;

    let row = |id: &str| {
        let start = dashboard.find(id).unwrap();
        let end = dashboard[start..].find("</li>").unwrap();
        dashboard[start..start + end].to_string()
    };
    assert!(row(&read).contains("Lu"));
    assert!(row(&protected).contains("Détruit"));
    assert!(row(&waiting).contains("En attente"));
    assert!(!dashboard.contains("CIPHERTEXT-MARKER"));
    assert!(!dashboard.contains(VERIFIER));
}

#[tokio::test]
async fn the_home_page_offers_login_then_the_member_options() {
    let server = TeamServer::start().await;
    let alice = server.session(ALICE).await;

    let visitor = server.send(Method::GET, "/", &[], b"").await.body;
    let member = server
        .send(Method::GET, "/", &[("cookie", &alice)], b"")
        .await
        .body;

    assert!(visitor.contains(r#"href="/auth/login""#));
    assert!(!visitor.contains(r#"value="1w""#));
    assert!(member.contains(r#"href="/shares""#));
    assert!(member.contains(r#"value="1w""#));
}

#[tokio::test]
async fn logging_out_ends_the_session() {
    let server = TeamServer::start().await;
    let alice = server.session(ALICE).await;

    server
        .send(Method::GET, "/auth/logout", &[("cookie", &alice)], b"")
        .await;
    let created = server.create_as(("cookie", &alice), "1w").await;

    assert_eq!(created.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_read_receipt_goes_to_the_member_address_with_the_label_they_typed() {
    let inbox = Inbox::start().await;
    let mailer = Mailer::new(&inbox.url, "pli@vault.example").unwrap();
    let server = TeamServer::start_with(Some(mailer), Anonymous::default()).await;
    let alice = server.session(ALICE).await;
    let id = server
        .send(
            Method::POST,
            "/api/secrets?expires=1d&label=Acc%C3%A8s%20FTP%2C%20AVL-27",
            &[("cookie", &alice), ("sec-fetch-site", "same-origin")],
            AGE_FILE,
        )
        .await
        .body;

    server
        .send(Method::POST, &format!("/api/secrets/{id}/reveal"), &[], b"")
        .await;
    let mail = inbox.next().await;
    let dashboard = server
        .send(Method::GET, "/shares", &[("cookie", &alice)], b"")
        .await
        .body;

    assert_eq!(mail.to, "alice@inrage.example");
    assert!(mail.data.contains("« Accès FTP, AVL-27 »"));
    assert!(dashboard.contains("Accès FTP, AVL-27"));
}

#[tokio::test]
async fn a_label_with_a_line_break_is_refused() {
    let server = TeamServer::start().await;
    let alice = server.session(ALICE).await;

    let created = server
        .send(
            Method::POST,
            "/api/secrets?expires=1d&label=FTP%0D%0ABcc%3A%20eve%40example.org",
            &[("cookie", &alice), ("sec-fetch-site", "same-origin")],
            AGE_FILE,
        )
        .await;

    assert_eq!(created.status, StatusCode::BAD_REQUEST);
}

#[test]
fn a_share_nobody_opened_before_its_deadline_reads_as_expired() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(&dir.path().join("pli.db")).unwrap();
    let deadline = pli_server::now() + 3_600;
    store
        .insert(
            "a1",
            AGE_FILE,
            deadline - 3_600,
            deadline,
            None,
            Some(&pli_server::Entry {
                owner: "alice",
                email: None,
                label: None,
                language: Language::Fr,
            }),
        )
        .unwrap();

    let before = store.shares("alice", deadline - 1).unwrap();
    let after = store.shares("alice", deadline).unwrap();

    assert_eq!(before[0].status, ShareStatus::Waiting);
    assert_eq!(after[0].status, ShareStatus::Expired);
}

#[tokio::test]
async fn a_team_member_may_share_a_text_longer_than_ten_kilobytes() {
    let server = TeamServer::start().await;
    let session = server.session(ALICE).await;
    let long_text = [AGE_FILE, &[b'a'; 20_480]].concat();

    let created = server
        .send(
            Method::POST,
            "/api/secrets?expires=1h",
            &[("cookie", &session), ("sec-fetch-site", "same-origin")],
            &long_text,
        )
        .await;

    assert_eq!(created.status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_anonymous_rate_limit_does_not_apply_to_the_team() {
    let server = TeamServer::start().await;
    let session = server.session(ALICE).await;

    for _ in 0..=ANONYMOUS_PER_HOUR {
        let created = server.create_as(("cookie", &session), "1h").await;
        assert_eq!(created.status, StatusCode::CREATED);
    }
}

#[tokio::test]
async fn closing_anonymous_creation_leaves_the_team_free_to_share() {
    let closed = Anonymous {
        enabled: false,
        ..Anonymous::default()
    };
    let server = TeamServer::start_with(None, closed).await;
    let session = server.session(ALICE).await;

    let created = server.create_as(("cookie", &session), "1h").await;
    let home = server
        .send(Method::GET, "/", &[("cookie", &session)], b"")
        .await;

    assert_eq!(created.status, StatusCode::CREATED);
    assert!(home.body.contains(r#"id="share""#));
}

#[tokio::test]
async fn the_page_of_a_team_share_does_not_say_anonymously() {
    let server = TeamServer::start().await;
    let session = server.session(ALICE).await;
    let id = server.create_as(("cookie", &session), "1h").await.body;

    let page = server
        .send(Method::GET, &format!("/s/{id}"), &[], b"")
        .await;

    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("anonymement"));
}

#[tokio::test]
async fn an_administrator_deletes_any_share_by_its_id() {
    let server = TeamServer::start().await;
    let id = server.create_anonymously().await;
    let session = server.session(CAROL).await;

    let deleted = server.delete_as(("cookie", &session), &id).await;

    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert_eq!(server.reveal(&id).await, StatusCode::NOT_FOUND);
    assert_eq!(
        server.delete_as(("cookie", &session), &id).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn only_the_administrator_group_may_delete_a_share() {
    let server = TeamServer::start().await;
    let id = server.create_anonymously().await;
    let session = server.session(BOB).await;

    let by_member = server.delete_as(("cookie", &session), &id).await;
    let by_anonymous = server.delete_as(("x-nobody", "1"), &id).await;

    assert_eq!(by_member, StatusCode::FORBIDDEN);
    assert_eq!(by_anonymous, StatusCode::FORBIDDEN);
    assert_eq!(server.reveal(&id).await, StatusCode::OK);
}

#[tokio::test]
async fn only_an_administrator_sees_the_delete_form() {
    let server = TeamServer::start().await;
    let carol = server.session(CAROL).await;
    let bob = server.session(BOB).await;

    let for_admin = server
        .send(Method::GET, "/shares", &[("cookie", &carol)], b"")
        .await;
    let for_member = server
        .send(Method::GET, "/shares", &[("cookie", &bob)], b"")
        .await;

    assert!(for_admin.body.contains(r#"id="delete""#));
    assert!(!for_member.body.contains(r#"id="delete""#));
}

#[tokio::test]
async fn the_metrics_count_shares_without_naming_any() {
    let server = TeamServer::start().await;
    let member = format!("Bearer {}", server.provider.access_token(ALICE));
    let team = server
        .create_as(("authorization", &member), "1w")
        .await
        .body;
    let read = server.create_anonymously().await;
    let unread = server.create_anonymously().await;
    server.reveal(&read).await;
    pli_server::purge(
        &server.store,
        None,
        &server.metrics,
        pli_server::now() + ONE_WEEK_LATER,
    )
    .await
    .unwrap();

    let scraped = server.scrape().await;

    assert_eq!(scraped.status, StatusCode::OK);
    for line in [
        "pli_secrets_created_total{origin=\"team\"} 1",
        "pli_secrets_created_total{origin=\"anonymous\"} 2",
        "pli_secrets_read_total 1",
        "pli_secrets_expired_total 2",
        &format!("pli_anonymous_bytes_total {}", 2 * AGE_FILE.len()),
    ] {
        assert!(scraped.body.lines().any(|l| l == line), "missing {line}");
    }
    for id in [&team, &read, &unread] {
        assert!(!scraped.body.contains(id.as_str()));
    }
    assert!(!scraped.body.contains("CIPHERTEXT-MARKER"));
}
