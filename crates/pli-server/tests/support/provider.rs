#![allow(dead_code)]

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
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

pub const OUTAGE_TOKEN: &str = "outage";

pub struct Grant {
    account: Account,
    nonce: String,
    challenge: String,
}

#[derive(Default)]
pub struct Ledger {
    codes: HashMap<String, Grant>,
    tokens: HashMap<String, Account>,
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

    pub fn access_token(&self, account: Account) -> String {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.issued += 1;
        let token = format!("token-{}", ledger.issued);
        ledger.tokens.insert(token.clone(), account);
        token
    }
}

pub async fn discovery(State(provider): State<Provider>) -> Json<serde_json::Value> {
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

pub async fn jwks(State(provider): State<Provider>) -> Json<CoreJsonWebKeySet> {
    Json(CoreJsonWebKeySet::new(vec![
        provider.key.as_verification_key(),
    ]))
}

pub async fn token(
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

pub async fn userinfo(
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
