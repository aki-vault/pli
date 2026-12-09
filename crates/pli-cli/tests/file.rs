#[path = "support/serve.rs"]
mod serve;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use pli_cli::{Link, Received};
use pli_crypto::StreamEncryptor;
use serve::serve;
use std::sync::{Arc, Mutex};

const MIB: usize = 1024 * 1024;
const ID: &str = "4f2a9c";
const NAME: &str = "dump 2026-12-09.sql.gz";

struct Bucket {
    base: String,
    name: Vec<u8>,
    ciphertext: Vec<u8>,
    left: Mutex<i64>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn download(State(bucket): State<Arc<Bucket>>, Path(id): Path<String>) -> Response {
    let mut left = bucket.left.lock().unwrap();
    if id != ID || *left == 0 {
        return StatusCode::NOT_FOUND.into_response();
    }
    *left -= 1;
    axum::Json(serde_json::json!({
        "url": format!("{}/bucket/{ID}?X-Amz-Signature=abc", bucket.base),
        "name": hex(&bucket.name),
        "left": *left,
    }))
    .into_response()
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn shared_link(plaintext: &[u8]) -> String {
    let identity = pli_crypto::generate_identity();
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();
    let mut ciphertext = encryptor.push(plaintext).unwrap();
    ciphertext.extend(encryptor.finish().unwrap());
    let name = pli_crypto::encrypt(&identity.public, NAME.as_bytes()).unwrap();
    let base = serve(|base| {
        let bucket = Arc::new(Bucket {
            base: base.to_string(),
            name,
            ciphertext,
            left: Mutex::new(3),
        });
        Router::new()
            .route(
                "/api/secrets/{id}/reveal",
                post(|| async { StatusCode::NOT_FOUND }),
            )
            .route("/api/files/{id}/download", post(download))
            .route(
                "/bucket/{id}",
                get(|State(bucket): State<Arc<Bucket>>| async move { bucket.ciphertext.clone() }),
            )
            .with_state(bucket)
    });
    format!("{base}/s/{ID}#{}", identity.secret)
}

#[test]
fn a_shared_file_streams_out_decrypted_with_its_name_and_downloads_left() {
    let plaintext = sample(3 * MIB + 12_345);
    let link = Link::parse(&shared_link(&plaintext)).unwrap();

    let mut output = Vec::new();
    let received = pli_cli::get(&link, None, &mut output).unwrap();

    assert!(matches!(received, Received::File { ref name, left: 2 } if name == NAME));
    assert!(output == plaintext);
}
