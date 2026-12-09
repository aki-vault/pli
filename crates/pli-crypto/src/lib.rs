use age::secrecy::ExposeSecret;
use age::stream::StreamWriter;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::fmt;
use std::io::{self, Write};
use std::rc::Rc;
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
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("invalid age key"),
            Error::Encrypt(e) => e.fmt(f),
            Error::Decrypt(e) => e.fmt(f),
            Error::Random(e) => e.fmt(f),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Default)]
struct Output(Rc<RefCell<Vec<u8>>>);

impl Output {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut self.0.borrow_mut())
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct StreamEncryptor {
    writer: Option<StreamWriter<Output>>,
    output: Output,
}

impl StreamEncryptor {
    pub fn new(recipient: &str) -> Result<Self, Error> {
        let recipient =
            age::pq::Recipient::from_str(recipient.trim()).map_err(|_| Error::InvalidKey)?;
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(Error::Encrypt)?;
        let output = Output::default();
        let writer = encryptor.wrap_output(output.clone()).map_err(Error::Io)?;
        Ok(StreamEncryptor {
            writer: Some(writer),
            output,
        })
    }

    pub fn push(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let writer = self.writer.as_mut().ok_or_else(finished)?;
        writer.write_all(plaintext).map_err(Error::Io)?;
        Ok(self.output.take())
    }

    pub fn finish(&mut self) -> Result<Vec<u8>, Error> {
        let writer = self.writer.take().ok_or_else(finished)?;
        writer.finish().map_err(Error::Io)?;
        Ok(self.output.take())
    }
}

fn finished() -> Error {
    Error::Io(io::Error::other("encryption already finished"))
}

pub fn generate_identity() -> Identity {
    identity_of(&age::pq::Identity::generate())
}

fn identity_of(identity: &age::pq::Identity) -> Identity {
    Identity {
        secret: identity.to_string().expose_secret().to_string(),
        public: identity.to_public().to_string(),
    }
}

pub fn is_valid_identity(identity: &str) -> bool {
    parse_identity(identity).is_ok()
}

pub fn is_valid_recipient(recipient: &str) -> bool {
    age::pq::Recipient::from_str(recipient.trim()).is_ok()
}

fn parse_identity(identity: &str) -> Result<age::pq::Identity, Error> {
    age::pq::Identity::from_str(identity.trim()).map_err(|_| Error::InvalidKey)
}

pub fn encrypt(recipient: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let recipient =
        age::pq::Recipient::from_str(recipient.trim()).map_err(|_| Error::InvalidKey)?;
    age::encrypt(&recipient, plaintext).map_err(Error::Encrypt)
}

pub fn encrypt_for(recipients: &[&str], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let recipients = recipients
        .iter()
        .map(|recipient| {
            age::pq::Recipient::from_str(recipient.trim()).map_err(|_| Error::InvalidKey)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(Error::Encrypt)?;
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).map_err(Error::Io)?;
    writer.write_all(plaintext).map_err(Error::Io)?;
    writer.finish().map_err(Error::Io)?;
    Ok(ciphertext)
}

pub fn decrypt(identity: &str, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let identity = parse_identity(identity)?;
    age::decrypt(&identity, ciphertext).map_err(Error::Decrypt)
}

pub fn decrypt_reader<R: io::Read>(identity: &str, ciphertext: R) -> Result<impl io::Read, Error> {
    let identity = parse_identity(identity)?;
    age::Decryptor::new(ciphertext)
        .and_then(|decryptor| decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)))
        .map_err(Error::Decrypt)
}

pub fn encrypt_with_passphrase(
    recipient: &str,
    passphrase: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let inner = age::encrypt(&scrypt_recipient(passphrase), plaintext).map_err(Error::Encrypt)?;
    encrypt(recipient, &inner)
}

pub fn decrypt_with_passphrase(
    identity: &str,
    passphrase: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let inner = decrypt(identity, ciphertext)?;
    age::decrypt(&scrypt_identity(passphrase), &inner).map_err(Error::Decrypt)
}

pub fn encrypt_identity(secret: &str, passphrase: &str) -> Result<String, Error> {
    let identity = identity_of(&parse_identity(secret)?);
    let file = format!("# public key: {}\n{}\n", identity.public, identity.secret);
    age::encrypt_and_armor(&scrypt_recipient(passphrase), file.as_bytes()).map_err(Error::Encrypt)
}

pub fn decrypt_identity(backup: &str, passphrase: &str) -> Result<Identity, Error> {
    let file = age::decrypt(&scrypt_identity(passphrase), backup.trim().as_bytes())
        .map_err(Error::Decrypt)?;
    let secret = std::str::from_utf8(&file)
        .ok()
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))
        })
        .ok_or(Error::InvalidKey)?;
    Ok(identity_of(&parse_identity(secret)?))
}

fn scrypt_recipient(passphrase: &str) -> age::scrypt::Recipient {
    let mut scrypt = age::scrypt::Recipient::new(passphrase.to_owned().into());
    scrypt.set_work_factor(PASSPHRASE_WORK_FACTOR);
    scrypt
}

fn scrypt_identity(passphrase: &str) -> age::scrypt::Identity {
    let mut scrypt = age::scrypt::Identity::new(passphrase.to_owned().into());
    scrypt.set_max_work_factor(PASSPHRASE_WORK_FACTOR);
    scrypt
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
