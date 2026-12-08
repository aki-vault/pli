use age::secrecy::ExposeSecret;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

#[cfg(target_arch = "wasm32")]
mod wasm;

const PASSPHRASE_WORK_FACTOR: u8 = 16;
const PASSWORD_MIN_LENGTH: usize = 12;
const PASSWORD_MAX_LENGTH: usize = 128;
const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-./:;=?@^_~";
const ALPHANUMERIC_COUNT: usize = 62;
const PASSWORD_SPECIALS: &[u8] = PASSWORD_ALPHABET.split_at(ALPHANUMERIC_COUNT).1;
const UNBIASED_BYTE_LIMIT: usize = 256 / PASSWORD_ALPHABET.len() * PASSWORD_ALPHABET.len();
const RANDOM_BATCH: usize = 64;

pub struct Identity {
    pub secret: String,
    pub public: String,
}

#[derive(Debug)]
pub enum Error {
    InvalidKey,
    Encrypt(age::EncryptError),
    Decrypt(age::DecryptError),
    Random(getrandom::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("invalid age key"),
            Error::Encrypt(e) => e.fmt(f),
            Error::Decrypt(e) => e.fmt(f),
            Error::Random(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

pub fn generate_identity() -> Identity {
    let identity = age::pq::Identity::generate();
    Identity {
        secret: identity.to_string().expose_secret().to_string(),
        public: identity.to_public().to_string(),
    }
}

pub fn is_valid_identity(identity: &str) -> bool {
    age::pq::Identity::from_str(identity.trim()).is_ok()
}

pub fn encrypt(recipient: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let recipient =
        age::pq::Recipient::from_str(recipient.trim()).map_err(|_| Error::InvalidKey)?;
    age::encrypt(&recipient, plaintext).map_err(Error::Encrypt)
}

pub fn decrypt(identity: &str, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let identity = age::pq::Identity::from_str(identity.trim()).map_err(|_| Error::InvalidKey)?;
    age::decrypt(&identity, ciphertext).map_err(Error::Decrypt)
}

pub fn encrypt_with_passphrase(
    recipient: &str,
    passphrase: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut scrypt = age::scrypt::Recipient::new(passphrase.to_owned().into());
    scrypt.set_work_factor(PASSPHRASE_WORK_FACTOR);
    let inner = age::encrypt(&scrypt, plaintext).map_err(Error::Encrypt)?;
    encrypt(recipient, &inner)
}

pub fn decrypt_with_passphrase(
    identity: &str,
    passphrase: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let inner = decrypt(identity, ciphertext)?;
    let mut scrypt = age::scrypt::Identity::new(passphrase.to_owned().into());
    scrypt.set_max_work_factor(PASSPHRASE_WORK_FACTOR);
    age::decrypt(&scrypt, &inner).map_err(Error::Decrypt)
}

pub fn passphrase_token(identity: &str, passphrase: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(identity.trim().as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(passphrase.as_bytes());
    hex(&mac.finalize().into_bytes())
}

pub fn token_verifier(token: &[u8]) -> String {
    hex(&Sha256::digest(token))
}

pub fn generate_password(length: usize) -> Result<String, Error> {
    let length = length.clamp(PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH);
    loop {
        let password = random_password(length)?;
        if password.bytes().any(|b| PASSWORD_SPECIALS.contains(&b)) {
            return Ok(password);
        }
    }
}

fn random_password(length: usize) -> Result<String, Error> {
    let mut password = String::with_capacity(length);
    let mut batch = [0u8; RANDOM_BATCH];
    while password.len() < length {
        getrandom::fill(&mut batch).map_err(Error::Random)?;
        let missing = length - password.len();
        password.extend(
            batch
                .iter()
                .map(|&b| usize::from(b))
                .filter(|&b| b < UNBIASED_BYTE_LIMIT)
                .map(|b| char::from(PASSWORD_ALPHABET[b % PASSWORD_ALPHABET.len()]))
                .take(missing),
        );
    }
    Ok(password)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
