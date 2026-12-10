#![allow(dead_code)]

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreRsaPrivateSigningKey,
};
use openidconnect::url::Url;
use openidconnect::{
    Audience, EmptyAdditionalClaims, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const CLIENT_ID: &str = "pli";
pub const TEAM_GROUP: &str = "pli-equipe";
pub const ADMIN_GROUP: &str = "pli-admin";
pub const SIGNING_KEY: &str = include_str!("../fixtures/oidc-signing-key.pem");

#[derive(Clone, Copy)]
pub struct Account {
    pub sub: &'static str,
    pub email: &'static str,
    pub groups: &'static [&'static str],
}

pub const ALICE: Account = Account {
    sub: "alice",
    email: "alice@inrage.example",
    groups: &["staff", TEAM_GROUP],
};

pub const BOB: Account = Account {
    sub: "bob",
    email: "bob@inrage.example",
    groups: &[TEAM_GROUP],
};

pub const CAROL: Account = Account {
    sub: "carol",
    email: "carol@inrage.example",
    groups: &[TEAM_GROUP, ADMIN_GROUP],
};

pub const CLIENT: Account = Account {
    sub: "client",
    email: "client@example.org",
    groups: &["staff"],
};

pub const OTHER_CLIENT_ID: &str = "grafana";
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

pub struct Grant {
    account: Account,
    nonce: String,
    challenge: String,
}

pub struct Device {
    user_code: String,
    account: Option<Account>,
    polled: bool,
    offline: bool,
}

#[derive(Default)]
pub struct Ledger {
    codes: HashMap<String, Grant>,
    tokens: HashMap<String, Account>,
    devices: HashMap<String, Device>,
    refresh_tokens: HashMap<String, Account>,
    issued: u32,
}

#[derive(Clone)]
pub struct Provider {
    pub url: String,
    pub key: Arc<CoreRsaPrivateSigningKey>,
    pub ledger: Arc<Mutex<Ledger>>,
}

impl Provider {
    pub async fn start() -> Self {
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
            .route("/device", post(device))
            .route("/userinfo", get(userinfo))
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        provider
    }

    pub fn authorize(&self, location: &Url, account: Account) -> String {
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

    pub fn approve(&self, user_code: &str, account: Account) {
        let mut ledger = self.ledger.lock().unwrap();
        let device = ledger
            .devices
            .values_mut()
            .find(|device| device.user_code == user_code)
            .unwrap_or_else(|| panic!("no device waits for {user_code}"));
        device.account = Some(account);
    }

    pub fn revoke(&self, token: &str) {
        self.ledger.lock().unwrap().tokens.remove(token);
    }

    fn issue(&self, prefix: &str) -> String {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.issued += 1;
        format!("{prefix}-{}", ledger.issued)
    }

    fn tokens(&self, account: Account, offline: bool) -> serde_json::Value {
        let refresh_token = offline.then(|| {
            let token = self.issue("refresh");
            let mut ledger = self.ledger.lock().unwrap();
            ledger.refresh_tokens.insert(token.clone(), account);
            token
        });
        json!({
            "access_token": self.access_token(account),
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": 3600,
        })
    }

    pub fn access_token(&self, account: Account) -> String {
        self.access_token_for(account, CLIENT_ID)
    }

    pub fn access_token_for(&self, account: Account, client_id: &str) -> String {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.issued += 1;
        let token = jwt(json!({
            "sub": account.sub,
            "aud": client_id,
            "azp": client_id,
            "jti": ledger.issued,
        }));
        ledger.tokens.insert(token.clone(), account);
        token
    }
}

fn jwt(claims: serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("{header}.{payload}.signature")
}

pub fn outage_token() -> String {
    jwt(json!({ "aud": CLIENT_ID, "azp": CLIENT_ID, "sub": "outage" }))
}

pub async fn discovery(State(provider): State<Provider>) -> Json<serde_json::Value> {
    let url = &provider.url;
    Json(json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
        "device_authorization_endpoint": format!("{url}/device"),
        "userinfo_endpoint": format!("{url}/userinfo"),
        "jwks_uri": format!("{url}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

pub async fn jwks(State(provider): State<Provider>) -> Json<CoreJsonWebKeySet> {
    Json(CoreJsonWebKeySet::new(vec![
        provider.key.as_verification_key(),
    ]))
}

type TokenReply = Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn oauth_error(error: &str) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error })))
}

pub async fn device(
    State(provider): State<Provider>,
    Form(form): Form<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    assert_eq!(form["client_id"], CLIENT_ID);
    let device_code = provider.issue("device");
    let user_code = provider.issue("USER");
    let offline = form["scope"]
        .split(' ')
        .any(|scope| scope == "offline_access");
    let device = Device {
        user_code: user_code.clone(),
        account: None,
        polled: false,
        offline,
    };
    provider
        .ledger
        .lock()
        .unwrap()
        .devices
        .insert(device_code.clone(), device);
    let url = &provider.url;
    Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": format!("{url}/device"),
        "verification_uri_complete": format!("{url}/device?code={user_code}"),
        "expires_in": 600,
        "interval": 0,
    }))
}

pub async fn token(
    State(provider): State<Provider>,
    Form(form): Form<HashMap<String, String>>,
) -> TokenReply {
    match form.get("grant_type").map(String::as_str) {
        Some(DEVICE_GRANT) => device_token(&provider, &form),
        Some("refresh_token") => refreshed_token(&provider, &form),
        _ => code_token(&provider, &form),
    }
}

fn device_token(provider: &Provider, form: &HashMap<String, String>) -> TokenReply {
    assert_eq!(form["client_id"], CLIENT_ID);
    let mut ledger = provider.ledger.lock().unwrap();
    let device = ledger
        .devices
        .get_mut(&form["device_code"])
        .ok_or_else(|| oauth_error("invalid_grant"))?;
    if !std::mem::replace(&mut device.polled, true) {
        return Err(oauth_error("authorization_pending"));
    }
    let account = device
        .account
        .ok_or_else(|| oauth_error("authorization_pending"))?;
    let offline = device.offline;
    ledger.devices.remove(&form["device_code"]);
    drop(ledger);
    Ok(Json(provider.tokens(account, offline)))
}

fn refreshed_token(provider: &Provider, form: &HashMap<String, String>) -> TokenReply {
    let account = provider
        .ledger
        .lock()
        .unwrap()
        .refresh_tokens
        .remove(&form["refresh_token"])
        .ok_or_else(|| oauth_error("invalid_grant"))?;
    Ok(Json(provider.tokens(account, true)))
}

fn code_token(provider: &Provider, form: &HashMap<String, String>) -> TokenReply {
    let invalid_grant = || oauth_error("invalid_grant");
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

pub async fn userinfo(
    State(provider): State<Provider>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if token == outage_token() {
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
