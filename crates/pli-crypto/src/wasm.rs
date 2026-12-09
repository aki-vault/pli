use futures::{StreamExt, TryStreamExt};
use std::io;
use std::str::FromStr;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_streams::{ReadableStream, readable::sys};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn js_err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

#[wasm_bindgen]
pub struct Encryptor(crate::StreamEncryptor);

#[wasm_bindgen]
impl Encryptor {
    #[wasm_bindgen(constructor)]
    pub fn new(recipients: Vec<String>) -> Result<Encryptor, JsError> {
        let recipients: Vec<&str> = recipients.iter().map(String::as_str).collect();
        crate::StreamEncryptor::for_recipients(&recipients)
            .map(Encryptor)
            .map_err(js_err)
    }

    pub fn push(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.push(plaintext).map_err(js_err)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        self.0.finish().map_err(js_err)
    }
}

#[wasm_bindgen]
pub async fn decrypt_stream(
    identity: String,
    ciphertext: sys::ReadableStream,
) -> Result<sys::ReadableStream, JsError> {
    let identity = age::pq::Identity::from_str(identity.trim()).map_err(js_err)?;
    let input = ReadableStream::from_raw(ciphertext)
        .into_stream()
        .map(|chunk| {
            chunk
                .map(|value| value.unchecked_into::<js_sys::Uint8Array>().to_vec())
                .map_err(|e| io::Error::other(format!("{e:?}")))
        })
        .into_async_read();
    let decryptor = age::Decryptor::new_async(input).await.map_err(js_err)?;
    let plaintext = decryptor
        .decrypt_async(std::iter::once(&identity as &dyn age::Identity))
        .map_err(js_err)?;
    Ok(ReadableStream::from_async_read(plaintext, STREAM_CHUNK_BYTES).into_raw())
}

#[wasm_bindgen]
pub fn generate_identity() -> Vec<String> {
    let identity = crate::generate_identity();
    vec![identity.secret, identity.public]
}

#[wasm_bindgen]
pub fn is_valid_identity(identity: &str) -> bool {
    crate::is_valid_identity(identity)
}

#[wasm_bindgen]
pub fn encrypt(recipient: &str, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::encrypt(recipient, plaintext).map_err(js_err)
}

#[wasm_bindgen]
pub fn encrypt_for(recipients: Vec<String>, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    let recipients: Vec<&str> = recipients.iter().map(String::as_str).collect();
    crate::encrypt_for(&recipients, plaintext).map_err(js_err)
}

#[wasm_bindgen]
pub fn decrypt(identity: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::decrypt(identity, ciphertext).map_err(js_err)
}

#[wasm_bindgen]
pub fn encrypt_with_passphrase(
    recipient: &str,
    passphrase: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    crate::encrypt_with_passphrase(recipient, passphrase, plaintext).map_err(js_err)
}

#[wasm_bindgen]
pub fn decrypt_with_passphrase(
    identity: &str,
    passphrase: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, JsError> {
    crate::decrypt_with_passphrase(identity, passphrase, ciphertext).map_err(js_err)
}

#[wasm_bindgen]
pub fn passphrase_token(identity: &str, passphrase: &str) -> String {
    crate::passphrase_token(identity, passphrase)
}

#[wasm_bindgen]
pub fn token_verifier(token: &str) -> String {
    crate::token_verifier(token.as_bytes())
}

#[wasm_bindgen]
pub fn generate_password(length: usize) -> Result<String, JsError> {
    crate::generate_password(length).map_err(js_err)
}

#[wasm_bindgen]
pub fn encrypt_identity(secret: &str, passphrase: &str) -> Result<String, JsError> {
    crate::encrypt_identity(secret, passphrase).map_err(js_err)
}

#[wasm_bindgen]
pub fn decrypt_identity(backup: &str, passphrase: &str) -> Result<Vec<String>, JsError> {
    crate::decrypt_identity(backup, passphrase)
        .map(|identity| vec![identity.secret, identity.public])
        .map_err(js_err)
}
