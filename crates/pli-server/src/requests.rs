use crate::i18n::Messages;
use crate::store::Upload;
use crate::store::{DROP_KEPT_SECONDS, Request};
use crate::{
    AGE_ENVELOPE_BYTES, AGE_HEADER, AppState, Completion, CreateParams, DOWNLOAD_URL_TTL, Entry,
    FILE_NAME_BYTES, ID_BYTES, LOGIN_PATH, Language, MAX_FILE_BYTES, MAX_STORED_BYTES, NewFile,
    PART_URL_TTL, Receipt, SESSION_BYTES, STREAM_CHUNK_BYTES, Store, abandon_upload,
    complete_parts, hex, internal_error, member, notify, now, part_count, part_number_refusal,
    random_hex, redirect, report, sender_upload, stored_bytes, upload_verifier, utc, valid_label,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

const DROP_NAME_BYTES: usize = FILE_NAME_BYTES + 2 * AGE_ENVELOPE_BYTES;
const MAX_DROP_BYTES: u64 = MAX_STORED_BYTES + AGE_ENVELOPE_BYTES as u64;
const BROWSER_PART_BYTES: u64 = 16 * 1_024 * 1_024;
const DROP_PART_BYTES: i64 =
    (stored_bytes(BROWSER_PART_BYTES + STREAM_CHUNK_BYTES) + AGE_ENVELOPE_BYTES as u64) as i64;
const DROP_MAX_PARTS: u16 = (MAX_FILE_BYTES / BROWSER_PART_BYTES) as u16 + 1;

#[derive(Deserialize)]
pub(crate) struct PartParams {
    size: Option<i64>,
}

#[derive(Serialize)]
struct DropFile {
    url: String,
    name: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "drop.html")]
struct DropPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    open: Option<OpenRequest>,
    files: bool,
    max_file_bytes: u64,
}

struct OpenRequest {
    label: Option<String>,
    member_key: String,
    rescue_key: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "requests.html")]
struct RequestsPage {
    name: String,
    lang: Language,
    t: &'static Messages,
    login: bool,
    member: bool,
    abuse: Option<String>,
    requests: Vec<RequestRow>,
}

struct RequestRow {
    id: String,
    label: Option<String>,
    created: String,
    expires: String,
    status: &'static str,
    kind: &'static str,
    changed: Option<String>,
    waiting: bool,
    readable_until: Option<String>,
    size: Option<i64>,
}

impl RequestRow {
    fn new(request: Request, t: &Messages, now: i64) -> Self {
        let expired = request.expires_at <= now;
        let (status, kind, changed) = match (request.destroyed_at, request.received_at) {
            (Some(at), _) => (t.destroyed, "dead", Some(at)),
            (None, Some(at)) => (t.received_status, "read", Some(at)),
            (None, None) if expired => (t.expired, "exp", None),
            (None, None) => (t.waiting, "wait", None),
        };
        let readable = request
            .destroyed_at
            .is_none()
            .then_some(request.received_at)
            .flatten();
        RequestRow {
            id: request.id,
            label: request.label,
            created: utc(request.created_at),
            expires: utc(request.expires_at),
            status,
            kind,
            changed: changed.map(utc),
            waiting: changed.is_none() && !expired,
            readable_until: readable.map(|at| utc(at + DROP_KEPT_SECONDS)),
            size: request.size,
        }
    }
}

pub(crate) async fn requests_page(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return redirect(LOGIN_PATH, &[]),
        Err(response) => return response,
    };
    let requests = match state.store.requests(&owner.subject) {
        Ok(requests) => requests,
        Err(e) => return internal_error(e),
    };
    let lang = Language::negotiate(&headers, state.site.default_language);
    let t = lang.messages();
    let now = now();
    RequestsPage {
        name: state.site.name.clone(),
        lang,
        t,
        login: true,
        member: true,
        abuse: state.anonymous.abuse_contact.clone(),
        requests: requests
            .into_iter()
            .map(|request| RequestRow::new(request, t, now))
            .collect(),
    }
    .into_response()
}

pub(crate) async fn drop_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let open = match state.store.open_request(&id, now()) {
        Ok(open) => open.map(|(label, member_key)| OpenRequest {
            label,
            member_key,
            rescue_key: oidc.rescue_key.clone(),
        }),
        Err(e) => return internal_error(e),
    };
    let lang = Language::negotiate(&headers, state.site.default_language);
    DropPage {
        name: state.site.name.clone(),
        lang,
        t: lang.messages(),
        login: false,
        member: false,
        abuse: state.anonymous.abuse_contact.clone(),
        open,
        files: state.storage.is_some(),
        max_file_bytes: MAX_FILE_BYTES,
    }
    .into_response()
}

pub(crate) async fn create_request(
    State(state): State<AppState>,
    Query(params): Query<CreateParams>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(Some(label)) = valid_label(params.label.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "label required").into_response();
    };
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    };
    match state.store.member_key(&owner.subject) {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::CONFLICT, "create your key first").into_response(),
        Err(e) => return internal_error(e),
    }
    let entry = Entry {
        owner: &owner.subject,
        email: owner.email.as_deref(),
        label: Some(label),
        language: Language::negotiate(&headers, state.site.default_language),
    };
    let id = match random_hex(ID_BYTES) {
        Ok(id) => id,
        Err(e) => return internal_error(e),
    };
    let created_at = now();
    match state.store.insert_request(
        &id,
        &entry,
        created_at,
        created_at + params.expires.seconds(),
    ) {
        Ok(()) => (StatusCode::CREATED, id).into_response(),
        Err(e) => internal_error(e),
    }
}

pub(crate) async fn fill_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if !body.starts_with(AGE_HEADER) {
        return (StatusCode::BAD_REQUEST, "not an age file").into_response();
    }
    match state.store.fill_request(&id, &body, now()) {
        Ok(Some(notice)) => {
            notify(&state, notice, Receipt::Received);
            state.metrics.drop_received();
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}

pub(crate) async fn read_drop(
    State(state): State<AppState>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    };
    match state.store.request_drop(&id, &owner.subject, now()) {
        Ok(Some(ciphertext)) => ciphertext.into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}

pub(crate) async fn delete_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    };
    match state.store.close_request(&id, &owner.subject, now()) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}

pub(crate) async fn start_drop_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    name: Bytes,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !name.starts_with(AGE_HEADER) || name.len() > DROP_NAME_BYTES {
        return (StatusCode::BAD_REQUEST, "not an encrypted file name").into_response();
    }
    match state.store.open_request(&id, now()) {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return internal_error(e),
    }
    let token = match random_hex(SESSION_BYTES) {
        Ok(token) => token,
        Err(e) => return internal_error(e),
    };
    let upload_id = match storage.start_upload(&id).await {
        Ok(upload_id) => upload_id,
        Err(e) => {
            report("upload start failed", e);
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let verifier = pli_crypto::token_verifier(token.as_bytes());
    let started = state
        .store
        .start_drop_upload(&id, &name, &upload_id, &verifier, now());
    let (abandoned, response) = match started {
        Ok(Some(previous)) => (previous, created(id.clone(), token)),
        Ok(None) => (Some(upload_id), StatusCode::NOT_FOUND.into_response()),
        Err(e) => (Some(upload_id), internal_error(e)),
    };
    if let Some(abandoned) = abandoned {
        abandon_upload(storage, &id, &abandoned).await;
    }
    response
}

fn created(id: String, token: String) -> Response {
    (StatusCode::CREATED, Json(NewFile { id, token })).into_response()
}

pub(crate) async fn drop_part(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, u16)>,
    Query(part): Query<PartParams>,
    headers: HeaderMap,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if number > DROP_MAX_PARTS {
        return (StatusCode::BAD_REQUEST, "too many parts").into_response();
    }
    if let Some(refusal) = part_number_refusal(number) {
        return refusal;
    }
    let Some(size) = part
        .size
        .filter(|size| (1..=DROP_PART_BYTES).contains(size))
    else {
        return (StatusCode::BAD_REQUEST, "part size out of range").into_response();
    };
    let upload = upload_verifier(&headers)
        .and_then(|verifier| sender_upload(&state, &id, &verifier, Store::drop_file_upload));
    match upload {
        Ok(Upload::Pending { upload_id, .. }) => storage
            .part_url(&id, &upload_id, number, Some(size), PART_URL_TTL)
            .into_response(),
        Ok(Upload::Finished) => StatusCode::NOT_FOUND.into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn complete_drop_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    count: String,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (count, verifier) = match (part_count(&count), upload_verifier(&headers)) {
        (Ok(count), Ok(verifier)) => (count, verifier),
        (Err(response), _) | (_, Err(response)) => return response,
    };
    let upload_id = match sender_upload(&state, &id, &verifier, Store::drop_file_upload) {
        Ok(Upload::Pending { upload_id, .. }) => upload_id,
        Ok(Upload::Finished) => return StatusCode::NO_CONTENT.into_response(),
        Err(response) => return response,
    };
    let size = match complete_parts(storage, &id, &upload_id, count, MAX_DROP_BYTES).await {
        Ok(Completion::Done(size)) => size,
        Ok(Completion::TooLarge) => {
            abandon_upload(storage, &id, &upload_id).await;
            return (StatusCode::PAYLOAD_TOO_LARGE, "file too large").into_response();
        }
        Err(response) => return response,
    };
    match state.store.receive_drop_file(&id, &verifier, size, now()) {
        Ok(Some(notice)) => {
            notify(&state, notice, Receipt::Received);
            state.metrics.drop_received();
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}

pub(crate) async fn fetch_drop_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(storage) = &state.storage else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let owner = match member(&state, &method, &headers).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(response) => return response,
    };
    match state.store.dropped_file_name(&id, &owner.subject, now()) {
        Ok(Some(name)) => Json(DropFile {
            url: storage.download_url(&id, DOWNLOAD_URL_TTL),
            name: hex(&name),
        })
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal_error(e),
    }
}
