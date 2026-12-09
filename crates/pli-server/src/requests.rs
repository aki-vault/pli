use crate::{
    AGE_HEADER, AppState, CreateParams, Entry, ID_BYTES, Language, Receipt, internal_error, member,
    notify, now, random_hex, valid_label,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};

pub(crate) async fn create_request(
    State(state): State<AppState>,
    Query(params): Query<CreateParams>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(label) = valid_label(params.label.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "invalid label").into_response();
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
        label,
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
