use wasm_bindgen::prelude::*;

fn js_err(e: crate::Error) -> JsError {
    JsError::new(&e.to_string())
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
