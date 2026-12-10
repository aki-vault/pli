mod auth;
mod i18n;
mod limit;
mod mail;
mod metrics;
mod report;
mod requests;
mod storage;
mod store;

use askama::Template;
use askama_web::WebTemplate;
use axum::Extension;
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, LOCATION, REFERRER_POLICY,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tower_http::services::ServeDir;
use tower_http::set_header::{SetResponseHeader, SetResponseHeaderLayer};

use auth::{AuthError, CALLBACK_PATH};
pub use auth::{Oidc, OidcConfig};
pub use i18n::Language;
use i18n::Messages;
use limit::{Quota, RateLimit};
pub use mail::Mailer;
use mail::Receipt;
pub use metrics::{Metrics, metrics_app};
pub use report::{report, sentry_options};
use storage::{MAX_PARTS, Part};
pub use storage::{Storage, StorageConfig, StorageError};
pub use store::{Entry, ShareStatus, Store, now};
use store::{Member, Notice, Reveal, Sender, Share, Upload};

const AGE_HEADER: &[u8] = b"age-encryption.org/v1\n";
const ID_BYTES: usize = 16;
const SESSION_BYTES: usize = 32;
const VERIFIER_HEADER: &str = "pli-verifier";
const SHA256_HEX_LEN: usize = 64;
const SESSION_COOKIE: &str = "pli_session";
const LOGIN_COOKIE: &str = "pli_login";
const FETCH_SITE_HEADER: &str = "sec-fetch-site";
const HOST_ONLY_PREFIX: &str = "__Host-";
const LOGIN_PATH: &str = "/auth/login";
const SESSION_SECONDS: i64 = 12 * 3_600;
const LOGIN_SECONDS: i64 = 600;
const LABEL_MAX_CHARS: usize = 200;
const KEY_PASSPHRASE_MIN_CHARS: usize = 12;
const ANONYMOUS_TEXT_BYTES: usize = 10 * 1_024;
const ANONYMOUS_PER_HOUR: usize = 20;
const ANONYMOUS_FILE_BYTES: usize = 10 * 1_024 * 1_024;
const ANONYMOUS_BYTES_PER_HOUR: usize = 100 * 1_024 * 1_024;
const ANONYMOUS_STORED_BYTES: usize = 2 * 1_024 * 1_024 * 1_024;
const AGE_ENVELOPE_BYTES: usize = 2 * 1_024;
const FILE_NAME_BYTES: usize = 1_024;
const UPLOAD_HEADER: &str = "pli-upload";
const LABEL_HEADER: &str = "pli-label";
const PART_URL_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_FILE_BYTES: u64 = 5 * 1_024 * 1_024 * 1_024;
const STREAM_CHUNK_BYTES: u64 = 64 * 1_024;
const STREAM_TAG_BYTES: u64 = 16;
const MAX_STORED_BYTES: u64 = stored_bytes(MAX_FILE_BYTES);
const DOWNLOAD_URL_TTL: Duration = Duration::from_secs(60);
const IPV6_NETWORK_SEGMENTS: usize = 4;
const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";

#[derive(Template, WebTemplate)]
#[template(path = "index.html")]
struct IndexPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    open: bool,
    files: bool,
    max_file_bytes: u64,
    dump_warning: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "secret.html")]
struct SecretPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    anonymous: bool,
    file: bool,
    size: Option<i64>,
}

#[derive(Template, WebTemplate)]
#[template(path = "shares.html")]
struct SharesPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    admin: bool,
    shares: Vec<ShareRow>,
}

#[derive(Template, WebTemplate)]
#[template(path = "key.html")]
struct KeyPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    public_key: String,
    passphrase_min: usize,
}

struct ShareRow {
    id: String,
    label: Option<String>,
    created: String,
    expires: String,
    status: &'static str,
    kind: &'static str,
    changed: Option<String>,
}

impl ShareRow {
    fn new(share: Share, t: &Messages) -> Self {
        let (status, kind) = match share.status {
            ShareStatus::Waiting => (t.waiting, "wait"),
            ShareStatus::Read => (t.read, "read"),
            ShareStatus::Expired => (t.expired, "exp"),
            ShareStatus::Destroyed => (t.destroyed, "dead"),
        };
        ShareRow {
            id: share.id,
            label: share.label,
            created: utc(share.created_at),
            expires: utc(share.expires_at),
            status,
            kind,
            changed: share.changed_at.map(utc),
        }
    }
}

pub(crate) fn utc(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
enum Expiry {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "1d")]
    Day,
    #[serde(rename = "1w")]
    Week,
}

impl Expiry {
    fn seconds(self) -> i64 {
        match self {
            Expiry::Hour => 3_600,
            Expiry::Day => 86_400,
            Expiry::Week => 604_800,
        }
    }
}

#[derive(Deserialize)]
struct CreateParams {
    expires: Expiry,
    size: Option<usize>,
}

#[derive(Deserialize)]
struct KeyParams {
    #[serde(default)]
    replace: bool,
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
}

#[derive(Clone)]
pub struct Site {
    pub name: String,
    pub default_language: Language,
    pub dump_warning: Option<String>,
}

impl Default for Site {
    fn default() -> Self {
        Site {
            name: "Pli".to_string(),
            default_language: Language::Fr,
            dump_warning: None,
        }
    }
}

#[derive(Clone)]
pub struct Anonymous {
    pub enabled: bool,
    pub client_ip_header: Option<String>,
    pub abuse_contact: Option<String>,
    pub per_hour: usize,
    pub text_bytes: usize,
    pub file_bytes: usize,
    pub bytes_per_hour: usize,
    pub stored_bytes: usize,
}

impl Default for Anonymous {
    fn default() -> Self {
        Anonymous {
            enabled: true,
            client_ip_header: None,
            abuse_contact: None,
            per_hour: ANONYMOUS_PER_HOUR,
            text_bytes: ANONYMOUS_TEXT_BYTES,
            file_bytes: ANONYMOUS_FILE_BYTES,
            bytes_per_hour: ANONYMOUS_BYTES_PER_HOUR,
            stored_bytes: ANONYMOUS_STORED_BYTES,
        }
    }
}

#[derive(Clone)]
struct AppState {
    store: Store,
    oidc: Option<Arc<Oidc>>,
    mailer: Option<Arc<Mailer>>,
    site: Arc<Site>,
    anonymous: Arc<Anonymous>,
    limit: Arc<RateLimit>,
    metrics: Arc<Metrics>,
    storage: Option<Storage>,
}

#[derive(Serialize)]
struct NewFile {
    id: String,
    token: String,
}

#[derive(Serialize)]
struct FileLink {
    url: String,
    name: String,
    left: i64,
}

#[allow(clippy::too_many_arguments)]
pub fn app(
    store: Store,
    assets: &std::path::Path,
    site: Site,
    oidc: Option<Oidc>,
    mailer: Option<Mailer>,
    anonymous: Anonymous,
    metrics: Arc<Metrics>,
    storage: Option<Storage>,
) -> Router {
    let connect_src = match &storage {
        Some(storage) => format!("connect-src 'self' {}", storage.origin()),
        None => "connect-src 'self'".to_string(),
    };
    let csp = HeaderValue::try_from(format!("{CSP}; {connect_src}"))
        .expect("a URL origin is a valid header value");
    let state = AppState {
        store,
        oidc: oidc.map(Arc::new),
        mailer: mailer.map(Arc::new),
        site: Arc::new(site),
        anonymous: Arc::new(anonymous),
        limit: Arc::default(),
        metrics,
        storage,
    };
    let auth = Router::new()
        .route(LOGIN_PATH, get(log_in))
        .route(CALLBACK_PATH, get(callback))
        .route("/auth/logout", get(log_out))
        .route("/shares", get(shares_page))
        .route("/key", get(key_page))
        .route("/api/oidc", get(cli_login))
        .route("/api/key", put(put_key))
        .route("/api/secrets/{id}", delete(delete_secret))
        .route("/requests", get(requests::requests_page))
        .route("/d/{id}", get(requests::drop_page))
        .route("/api/requests", post(requests::create_request))
        .route("/api/requests/{id}", delete(requests::delete_request))
        .route(
            "/api/requests/{id}/drop",
            post(requests::fill_request).get(requests::read_drop),
        );
    let routes = Router::new()
        .route("/", get(index))
        .route("/s/{id}", get(secret_page))
        .route("/api/secrets", post(create_secret))
        .route("/api/secrets/{id}/reveal", post(reveal_secret));
    let files = Router::new()
        .route("/api/files", post(create_file))
        .route("/api/files/{id}/parts/{number}", post(file_part))
        .route("/api/files/{id}/complete", post(complete_file))
        .route("/api/files/{id}/download", post(download_file));
    let drop_files = Router::new()
        .route(
            "/api/requests/{id}/file",
            post(requests::start_drop_file).get(requests::fetch_drop_file),
        )
        .route(
            "/api/requests/{id}/parts/{number}",
            post(requests::drop_part),
        )
        .route(
            "/api/requests/{id}/complete",
            post(requests::complete_drop_file),
        );
    let routes = match (&state.oidc, &state.storage) {
        (Some(_), Some(_)) => routes.merge(auth).merge(files).merge(drop_files),
        (Some(_), None) => routes.merge(auth),
        (None, Some(_)) => routes.merge(files),
        (None, None) => routes,
    };
    routes
        .layer(header(CACHE_CONTROL, "no-store"))
        .nest_service(
            "/assets",
            SetResponseHeader::overriding(
                ServeDir::new(assets),
                CACHE_CONTROL,
                HeaderValue::from_static("no-cache"),
            ),
        )
        .layer(SetResponseHeaderLayer::overriding(
            CONTENT_SECURITY_POLICY,
            csp,
        ))
        .layer(header(REFERRER_POLICY, "no-referrer"))
        .layer(header(X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header(
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        ))
        .layer(header(
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ))
        .with_state(state)
}

pub async fn purge(
    store: &Store,
    mailer: Option<&Mailer>,
    metrics: &Metrics,
    now: i64,
) -> rusqlite::Result<usize> {
    let (secrets, unread) = store.purge_expired(now)?;
    metrics.expired(secrets);
    if let Some(mailer) = mailer.cloned() {
        tokio::spawn(async move {
            for notice in &unread {
                mailer.send(notice, Receipt::Expired).await;
            }
        });
    }
    Ok(secrets)
}

pub async fn purge_files(store: &Store, storage: &Storage, now: i64) -> rusqlite::Result<usize> {
    let files =
        remove_objects(storage, store.stale_files(now)?, |id| store.forget_file(id)).await?;
    let drops = remove_objects(storage, store.stale_drops(now)?, |id| {
        store.forget_drop_file(id)
    })
    .await?;
    Ok(files + drops)
}

async fn remove_objects(
    storage: &Storage,
    stale: Vec<(String, Option<String>)>,
    forget: impl Fn(&str) -> rusqlite::Result<()>,
) -> rusqlite::Result<usize> {
    let mut deleted = 0;
    for (id, upload_id) in stale {
        let removed = match upload_id {
            Some(upload_id) => match storage.abort_upload(&id, &upload_id).await {
                Ok(()) => storage.delete(&id).await,
                Err(e) => Err(e),
            },
            None => storage.delete(&id).await,
        };
        match removed {
            Ok(()) => {
                forget(&id)?;
                deleted += 1;
            }
            Err(e) => report("file deletion failed", e),
        }
    }
    Ok(deleted)
}

fn header(name: HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value))
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn cookie_name(name: &str, secure: bool) -> String {
    let prefix = if secure { HOST_ONLY_PREFIX } else { "" };
    format!("{prefix}{name}")
}

fn set_cookie(name: &str, value: &str, max_age: i64, secure: bool) -> String {
    let attribute = if secure { "; Secure" } else { "" };
    let name = cookie_name(name, secure);
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{attribute}")
}

fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(LOCATION, location.to_string())]).into_response();
    for cookie in cookies {
        match HeaderValue::from_str(cookie) {
            Ok(value) => response.headers_mut().append(SET_COOKIE, value),
            Err(e) => return internal_error(e),
        };
    }
    response
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_hex(bytes: usize) -> Result<String, getrandom::Error> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer)?;
    Ok(hex(&buffer))
}

fn internal_error(e: impl std::fmt::Display) -> Response {
    report("internal error", e);
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == SHA256_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn session_verifier(headers: &HeaderMap, secure: bool) -> Option<String> {
    cookie(headers, &cookie_name(SESSION_COOKIE, secure))
        .map(|token| pli_crypto::token_verifier(token.as_bytes()))
}

async fn member(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Option<Member>, Response> {
    let Some(oidc) = &state.oidc else {
        return Ok(None);
    };
    let bearer = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if let Some(token) = bearer {
        return oidc.member_from_token(token).await.map_err(|e| match e {
            AuthError::Rejected => StatusCode::UNAUTHORIZED.into_response(),
            AuthError::Provider(e) => {
                report("bearer check failed", e);
                StatusCode::BAD_GATEWAY.into_response()
            }
        });
    }
    let same_origin = headers
        .get(FETCH_SITE_HEADER)
        .is_some_and(|value| value == "same-origin");
    if method != Method::GET && !same_origin {
        return Ok(None);
    }
    match session_verifier(headers, oidc.secure_cookies) {
        Some(verifier) => state
            .store
            .session(&verifier, now())
            .map_err(internal_error),
        None => Ok(None),
    }
}

async fn index(State(state): State<AppState>, method: Method, headers: HeaderMap) -> Response {
    let lang = Language::negotiate(&headers, state.site.default_language);
    let member = match member(&state, &method, &headers).await {
        Ok(member) => member.is_some(),
        Err(response) => return response,
    };
    let open = member || state.anonymous.enabled;
    IndexPage {
        name: state.site.name.clone(),
        lang,
        t: lang.messages(),
        login: state.oidc.is_some(),
        member,
        abuse: state.anonymous.abuse_contact.clone(),
        open,
        files: open && state.storage.is_some(),
        max_file_bytes: if member {
            MAX_FILE_BYTES
        } else {
            state.anonymous.file_bytes as u64
        },
        dump_warning: state.site.dump_warning.clone(),
    }
    .into_response()
}

async fn secret_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let anonymous = match state.store.is_anonymous(&id) {
        Ok(anonymous) => anonymous,
        Err(e) => return internal_error(e),
    };
    let (file, size) = match state.store.file_size(&id) {
        Ok(size) => (size.is_some(), size.flatten()),
        Err(e) => return internal_error(e),
    };
    let lang = Language::negotiate(&headers, state.site.default_language);
    SecretPage {
        name: state.site.name.clone(),
        lang,
        t: lang.messages(),
        login: false,
        member: false,
        abuse: state.anonymous.abuse_contact.clone(),
        anonymous,
        file,
        size,
    }
    .into_response()
}

async fn shares_page(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return redirect(LOGIN_PATH, &[]),
        Err(response) => return response,
    };
    let shares = match state.store.shares(&owner.subject, now()) {
        Ok(shares) => shares,
        Err(e) => return internal_error(e),
    };
    let lang = Language::negotiate(&headers, state.site.default_language);
    let t = lang.messages();
    SharesPage {
        name: state.site.name.clone(),
        lang,
        t,
        login: true,
        member: true,
        abuse: state.anonymous.abuse_contact.clone(),
        admin: owner.admin,
        shares: shares
            .into_iter()
            .map(|share| ShareRow::new(share, t))
            .collect(),
    }
    .into_response()
}

async fn cli_login(State(state): State<AppState>) -> Response {
    match &state.oidc {
        Some(oidc) => Json(oidc.login.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn key_page(State(state): State<AppState>, method: Method, headers: HeaderMap) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return redirect(LOGIN_PATH, &[]),
        Err(response) => return response,
    };
    let public_key = match state.store.member_key(&owner.subject) {
        Ok(key) => key.unwrap_or_default(),
        Err(e) => return internal_error(e),
    };
    let lang = Language::negotiate(&headers, state.site.default_language);
    KeyPage {
        name: state.site.name.clone(),
        lang,
        t: lang.messages(),
        login: true,
        member: true,
        abuse: state.anonymous.abuse_contact.clone(),
        public_key,
        passphrase_min: KEY_PASSPHRASE_MIN_CHARS,
    }
    .into_response()
}

async fn put_key(
    State(state): State<AppState>,
    method: Method,
    Query(params): Query<KeyParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    };
    let public_key = body.trim();
    if !pli_crypto::is_valid_recipient(public_key) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match state
        .store
        .set_member_key(&owner.subject, public_key, params.replace, now())
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::CONFLICT.into_response(),
        Err(e) => internal_error(e),
    }
}

async fn log_in(State(state): State<AppState>) -> Response {
    let Some(oidc) = &state.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (url, pending) = oidc.login();
    let cookie = set_cookie(LOGIN_COOKIE, &pending, LOGIN_SECONDS, oidc.secure_cookies);
    redirect(&url, &[cookie])
}

async fn callback(
    State(state): State<AppState>,
    Query(params): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let secure = oidc.secure_cookies;
    let forget_login = set_cookie(LOGIN_COOKIE, "", 0, secure);
    let (Some(code), Some(returned_state)) = (params.code, params.state) else {
        return redirect("/", &[forget_login]);
    };
    let Some(pending) = cookie(&headers, &cookie_name(LOGIN_COOKIE, secure)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let member = match oidc.complete(pending, &returned_state, &code).await {
        Ok(Some(member)) => member,
        Ok(None) => return redirect("/", &[forget_login]),
        Err(AuthError::Rejected) => return StatusCode::BAD_REQUEST.into_response(),
        Err(AuthError::Provider(e)) => {
            report("login failed", e);
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let token = match random_hex(SESSION_BYTES) {
        Ok(token) => token,
        Err(e) => return internal_error(e),
    };
    let verifier = pli_crypto::token_verifier(token.as_bytes());
    if let Err(e) = state
        .store
        .open_session(&verifier, &member, now() + SESSION_SECONDS)
    {
        return internal_error(e);
    }
    let landing = match state.store.member_key(&member.subject) {
        Ok(Some(_)) => "/",
        Ok(None) => "/key",
        Err(e) => return internal_error(e),
    };
    let session = set_cookie(SESSION_COOKIE, &token, SESSION_SECONDS, secure);
    redirect(landing, &[session, forget_login])
}

async fn log_out(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let secure = state.oidc.as_ref().is_some_and(|oidc| oidc.secure_cookies);
    if let Some(verifier) = session_verifier(&headers, secure)
        && let Err(e) = state.store.close_session(&verifier)
    {
        return internal_error(e);
    }
    redirect("/", &[set_cookie(SESSION_COOKIE, "", 0, secure)])
}

fn valid_label(headers: &HeaderMap) -> Option<Option<String>> {
    let Some(value) = headers.get(LABEL_HEADER) else {
        return Some(None);
    };
    let label = percent_encoding::percent_decode(value.as_bytes())
        .decode_utf8()
        .ok()?;
    match label.trim() {
        "" => Some(None),
        label if label.chars().count() > LABEL_MAX_CHARS || label.chars().any(char::is_control) => {
            None
        }
        label => Some(Some(label.to_string())),
    }
}

fn client_address(
    headers: &HeaderMap,
    trusted_header: Option<&str>,
    peer: Option<SocketAddr>,
) -> Option<IpAddr> {
    trusted_header
        .and_then(|name| headers.get_all(name).iter().next_back())
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|address| address.trim().parse::<IpAddr>().ok())
        .or(peer.map(|peer| peer.ip()))
        .map(|address| address.to_canonical())
}

fn quota_key(address: Option<IpAddr>) -> String {
    match address {
        Some(IpAddr::V6(address)) => {
            let network = &address.segments()[..IPV6_NETWORK_SEGMENTS];
            let network: Vec<String> = network.iter().map(|s| format!("{s:x}")).collect();
            format!("{}::/64", network.join(":"))
        }
        Some(address) => address.to_string(),
        None => String::new(),
    }
}

const fn stored_bytes(plaintext: u64) -> u64 {
    plaintext
        + plaintext.div_ceil(STREAM_CHUNK_BYTES) * STREAM_TAG_BYTES
        + AGE_ENVELOPE_BYTES as u64
}

struct Submission {
    expires: Expiry,
    size: usize,
    max_size: usize,
}

fn anonymous_refusal(
    state: &AppState,
    submission: Submission,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Option<Response> {
    let refusal = |status, reason: &'static str| Some((status, reason).into_response());
    if !state.anonymous.enabled {
        return refusal(StatusCode::FORBIDDEN, "anonymous sharing is closed");
    }
    if submission.expires == Expiry::Week {
        return refusal(StatusCode::BAD_REQUEST, "expiration reserved to the team");
    }
    if submission.size > submission.max_size {
        return refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too large for an anonymous share",
        );
    }
    let trusted_header = state.anonymous.client_ip_header.as_deref();
    let peer = peer.map(|Extension(ConnectInfo(peer))| peer);
    let key = quota_key(client_address(headers, trusted_header, peer));
    let quota = Quota {
        shares: state.anonymous.per_hour,
        bytes: state.anonymous.bytes_per_hour,
    };
    if !state.limit.allow(&key, submission.size, &quota, now()) {
        return refusal(StatusCode::TOO_MANY_REQUESTS, "too many anonymous shares");
    }
    None
}

async fn create_secret(
    State(state): State<AppState>,
    Query(params): Query<CreateParams>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !body.starts_with(AGE_HEADER) {
        return (StatusCode::BAD_REQUEST, "not an age file").into_response();
    }
    let verifier = match headers.get(VERIFIER_HEADER).map(HeaderValue::to_str) {
        None => None,
        Some(Ok(value)) if is_sha256_hex(value) => Some(value),
        Some(_) => return (StatusCode::BAD_REQUEST, "invalid verifier").into_response(),
    };
    let Some(label) = valid_label(&headers) else {
        return (StatusCode::BAD_REQUEST, "invalid label").into_response();
    };
    let owner = match member(&state, &method, &headers).await {
        Ok(owner) => owner,
        Err(response) => return response,
    };
    let submission = Submission {
        expires: params.expires,
        size: body.len(),
        max_size: state.anonymous.text_bytes + AGE_ENVELOPE_BYTES,
    };
    if owner.is_none()
        && let Some(refusal) = anonymous_refusal(&state, submission, &headers, peer)
    {
        return refusal;
    }
    let entry = owner.as_ref().map(|owner| Entry {
        owner: &owner.subject,
        email: owner.email.as_deref(),
        label: label.as_deref(),
        language: Language::negotiate(&headers, state.site.default_language),
    });
    let created_at = now();
    let id = match random_hex(ID_BYTES) {
        Ok(id) => id,
        Err(e) => return internal_error(e),
    };
    let expires_at = created_at + params.expires.seconds();
    let inserted = match &entry {
        Some(entry) => state
            .store
            .insert(&id, &body, created_at, expires_at, verifier, entry)
            .map(|()| true),
        None => {
            let Ok(stored_cap) = i64::try_from(state.anonymous.stored_bytes) else {
                return internal_error("anonymous storage cap overflows");
            };
            state
                .store
                .insert_anonymous(&id, &body, expires_at, verifier, stored_cap)
        }
    };
    match inserted {
        Ok(true) => {
            match owner {
                Some(_) => state.metrics.created_by_team(),
                None => state.metrics.created_anonymously(body.len()),
            }
            (StatusCode::CREATED, id).into_response()
        }
        Ok(false) => storage_full(),
        Err(e) => internal_error(e),
    }
}

async fn delete_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    match member(&state, &method, &headers).await {
        Ok(Some(member)) if member.admin => {}
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    }
    match state.store.remove(&id, now()) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}

fn notify(state: &AppState, notice: Option<Notice>, receipt: Receipt) {
    if let (Some(notice), Some(mailer)) = (notice, state.mailer.clone()) {
        tokio::spawn(async move { mailer.send(&notice, receipt).await });
    }
}

async fn reveal_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
    token: Bytes,
) -> Response {
    let verifier = match std::str::from_utf8(&token) {
        Ok("") => None,
        Ok(token) if is_sha256_hex(token) => Some(pli_crypto::token_verifier(token.as_bytes())),
        _ => return (StatusCode::BAD_REQUEST, "invalid token").into_response(),
    };
    match state.store.take(&id, now(), verifier.as_deref()) {
        Ok(Reveal::Released(ciphertext, notice)) => {
            notify(&state, notice, Receipt::Read);
            state.metrics.read();
            ciphertext.into_response()
        }
        Ok(Reveal::Missing) => StatusCode::NOT_FOUND.into_response(),
        Ok(Reveal::Refused) => StatusCode::FORBIDDEN.into_response(),
        Ok(Reveal::Destroyed(notice)) => {
            notify(&state, notice, Receipt::Destroyed);
            StatusCode::GONE.into_response()
        }
        Err(e) => internal_error(e),
    }
}

async fn create_file(
    State(state): State<AppState>,
    Query(params): Query<CreateParams>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    method: Method,
    headers: HeaderMap,
    name: Bytes,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !name.starts_with(AGE_HEADER) || name.len() > FILE_NAME_BYTES + AGE_ENVELOPE_BYTES {
        return (StatusCode::BAD_REQUEST, "not an encrypted file name").into_response();
    }
    let Some(label) = valid_label(&headers) else {
        return (StatusCode::BAD_REQUEST, "invalid label").into_response();
    };
    let owner = match member(&state, &method, &headers).await {
        Ok(owner) => owner,
        Err(response) => return response,
    };
    let sender = match &owner {
        Some(owner) => Sender::Team(Entry {
            owner: &owner.subject,
            email: owner.email.as_deref(),
            label: label.as_deref(),
            language: Language::negotiate(&headers, state.site.default_language),
        }),
        None => match anonymous_file(&state, &params, &headers, peer) {
            Ok(sender) => sender,
            Err(refusal) => return refusal,
        },
    };
    let (id, token) = match (random_hex(ID_BYTES), random_hex(SESSION_BYTES)) {
        (Ok(id), Ok(token)) => (id, token),
        (Err(e), _) | (_, Err(e)) => return internal_error(e),
    };
    let upload_id = match storage.start_upload(&id).await {
        Ok(upload_id) => upload_id,
        Err(e) => {
            report("upload start failed", e);
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let created_at = now();
    let inserted = state.store.insert_file(
        &id,
        &name,
        &upload_id,
        &pli_crypto::token_verifier(token.as_bytes()),
        created_at,
        created_at + params.expires.seconds(),
        &sender,
    );
    let refusal = match inserted {
        Ok(true) => None,
        Ok(false) => Some(storage_full()),
        Err(e) => Some(internal_error(e)),
    };
    if let Some(refusal) = refusal {
        abandon_upload(storage, &id, &upload_id).await;
        return refusal;
    }
    match &sender {
        Sender::Team(_) => state.metrics.created_by_team(),
        Sender::Anonymous { size, .. } => state.metrics.created_anonymously(*size as usize),
    }
    (StatusCode::CREATED, Json(NewFile { id, token })).into_response()
}

fn storage_full() -> Response {
    (
        StatusCode::INSUFFICIENT_STORAGE,
        "anonymous storage is full",
    )
        .into_response()
}

fn anonymous_file(
    state: &AppState,
    params: &CreateParams,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Sender<'static>, Response> {
    let Some(size) = params.size.filter(|&size| size > 0) else {
        return Err((StatusCode::BAD_REQUEST, "size required").into_response());
    };
    let submission = Submission {
        expires: params.expires,
        size,
        max_size: stored_bytes(state.anonymous.file_bytes as u64) as usize,
    };
    if let Some(refusal) = anonymous_refusal(state, submission, headers, peer) {
        return Err(refusal);
    }
    let too_large = || internal_error("anonymous size overflows");
    Ok(Sender::Anonymous {
        size: i64::try_from(size).map_err(|_| too_large())?,
        stored_cap: i64::try_from(state.anonymous.stored_bytes).map_err(|_| too_large())?,
        upload_until: now() + PART_URL_TTL.as_secs() as i64,
    })
}

type UploadLookup = fn(&Store, &str, &str, i64) -> rusqlite::Result<Option<Upload>>;

fn upload_verifier(headers: &HeaderMap) -> Result<String, Response> {
    headers
        .get(UPLOAD_HEADER)
        .map(|token| pli_crypto::token_verifier(token.as_bytes()))
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn abandon_upload(storage: &Storage, id: &str, upload_id: &str) {
    if let Err(e) = storage.abort_upload(id, upload_id).await {
        report("upload abort failed", e);
    }
}

fn sender_upload(
    state: &AppState,
    id: &str,
    verifier: &str,
    lookup: UploadLookup,
) -> Result<Upload, Response> {
    match lookup(&state.store, id, verifier, now()) {
        Ok(Some(upload)) => Ok(upload),
        Ok(None) => Err(StatusCode::NOT_FOUND.into_response()),
        Err(e) => Err(internal_error(e)),
    }
}

async fn file_part(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, u16)>,
    headers: HeaderMap,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(refusal) = part_number_refusal(number) {
        return refusal;
    }
    match upload_verifier(&headers)
        .and_then(|verifier| sender_upload(&state, &id, &verifier, Store::upload))
    {
        Ok(Upload::Pending { size: Some(_), .. }) if number != 1 => (
            StatusCode::BAD_REQUEST,
            "an anonymous file is sent in one part",
        )
            .into_response(),
        Ok(Upload::Pending { upload_id, size }) => storage
            .part_url(&id, &upload_id, number, size, PART_URL_TTL)
            .into_response(),
        Ok(Upload::Finished) => StatusCode::NOT_FOUND.into_response(),
        Err(response) => response,
    }
}

fn part_number_refusal(number: u16) -> Option<Response> {
    (!(1..=MAX_PARTS).contains(&number))
        .then(|| (StatusCode::BAD_REQUEST, "part number out of range").into_response())
}

fn part_count(body: &str) -> Result<usize, Response> {
    body.trim()
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid part count").into_response())
}

enum Completion {
    Done(i64),
    TooLarge,
}

async fn complete_parts(
    storage: &Storage,
    id: &str,
    upload_id: &str,
    count: usize,
    max_size: u64,
) -> Result<Completion, Response> {
    let parts = storage.parts(id, upload_id).await.map_err(|e| {
        report("upload listing failed", e);
        StatusCode::BAD_GATEWAY.into_response()
    })?;
    if !is_whole(&parts, count) {
        return Err((StatusCode::CONFLICT, "parts missing").into_response());
    }
    let size: u64 = parts.iter().map(|part| part.size).sum();
    if size > max_size {
        return Ok(Completion::TooLarge);
    }
    if let Err(e) = storage.complete_upload(id, upload_id, &parts).await {
        report("upload completion failed", e);
        return Err(StatusCode::BAD_GATEWAY.into_response());
    }
    i64::try_from(size)
        .map(Completion::Done)
        .map_err(|_| internal_error("upload size overflows"))
}

fn is_whole(parts: &[Part], count: usize) -> bool {
    parts.len() == count
        && parts
            .iter()
            .zip(1..)
            .all(|(part, number)| part.number == number)
}

async fn complete_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    count: String,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let count = match part_count(&count) {
        Ok(count) => count,
        Err(refusal) => return refusal,
    };
    let (upload_id, reserved) = match upload_verifier(&headers)
        .and_then(|verifier| sender_upload(&state, &id, &verifier, Store::upload))
    {
        Ok(Upload::Pending { upload_id, size }) => (upload_id, size),
        Ok(Upload::Finished) => return StatusCode::NO_CONTENT.into_response(),
        Err(response) => return response,
    };
    let max_size = reserved.map_or(MAX_STORED_BYTES, |reserved| reserved as u64);
    match complete_parts(storage, &id, &upload_id, count, max_size).await {
        Ok(Completion::Done(size)) => match state.store.finish_upload(&id, size) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => internal_error(e),
        },
        Ok(Completion::TooLarge) => match state.store.remove(&id, now()) {
            Ok(_) => (StatusCode::PAYLOAD_TOO_LARGE, "file too large").into_response(),
            Err(e) => internal_error(e),
        },
        Err(response) => response,
    }
}

async fn download_file(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = now();
    let released_until = now + DOWNLOAD_URL_TTL.as_secs() as i64;
    match state.store.take_download(&id, now, released_until) {
        Ok(Some(download)) => {
            notify(&state, download.notice, Receipt::Read);
            state.metrics.read();
            Json(FileLink {
                url: storage.download_url(&id, DOWNLOAD_URL_TTL),
                name: hex(&download.name),
                left: download.left,
            })
            .into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}
