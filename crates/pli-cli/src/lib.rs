use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::fmt;
use std::io::{self, Write};

const PROTECTED: &str = "p.";
const SHARE_PATH: &str = "/s/";
const VERIFIER_HEADER: &str = "Pli-Verifier";
const HEX_RADIX: u32 = 16;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Expiry {
    #[value(name = "1h")]
    Hour,
    #[value(name = "1d")]
    Day,
}

impl Expiry {
    fn as_str(self) -> &'static str {
        match self {
            Expiry::Hour => "1h",
            Expiry::Day => "1d",
        }
    }
}

#[derive(Debug)]
pub enum Error {
    DamagedLink,
    NotFound,
    WrongPassphrase,
    TooManyAttempts,
    AnonymousClosed,
    TooLarge,
    TooManyShares,
    Status(StatusCode),
    UnexpectedAnswer,
    Http(reqwest::Error),
    Crypto(pli_crypto::Error),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::DamagedLink => f.write_str("this link is damaged, copy it again in full"),
            Error::NotFound => f.write_str("nothing here: already read, expired or never existed"),
            Error::WrongPassphrase => f.write_str("wrong passphrase"),
            Error::TooManyAttempts => {
                f.write_str("too many wrong passphrases, the secret was destroyed")
            }
            Error::AnonymousClosed => f.write_str("anonymous sharing is closed on this server"),
            Error::TooLarge => f.write_str("too large for an anonymous share"),
            Error::TooManyShares => f.write_str("too many anonymous shares, try again later"),
            Error::Status(status) => write!(f, "the server answered {status}"),
            Error::UnexpectedAnswer => f.write_str("the server sent an unexpected answer"),
            Error::Http(e) => write!(f, "cannot reach the server: {e}"),
            Error::Crypto(e) => write!(f, "cannot decrypt: {e}"),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e)
    }
}

impl From<pli_crypto::Error> for Error {
    fn from(e: pli_crypto::Error) -> Self {
        Error::Crypto(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub struct Link {
    server: String,
    id: String,
    key: String,
    pub protected: bool,
}

impl Link {
    pub fn parse(link: &str) -> Result<Link, Error> {
        let (address, fragment) = link.trim().split_once('#').ok_or(Error::DamagedLink)?;
        let (server, id) = address.rsplit_once(SHARE_PATH).ok_or(Error::DamagedLink)?;
        let protected = fragment.starts_with(PROTECTED);
        let key = fragment.strip_prefix(PROTECTED).unwrap_or(fragment);
        let is_id = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric());
        if !is_id || !server.contains("://") || !pli_crypto::is_valid_identity(key) {
            return Err(Error::DamagedLink);
        }
        Ok(Link {
            server: server.to_string(),
            id: id.to_string(),
            key: key.to_string(),
            protected,
        })
    }
}

pub enum Received {
    Text,
    File { name: String, left: i64 },
}

#[derive(Deserialize)]
struct FileLink {
    url: String,
    name: String,
    left: i64,
}

fn unhex(hex: &str) -> Result<Vec<u8>, Error> {
    let byte = |pair: &[u8]| {
        std::str::from_utf8(pair)
            .ok()
            .and_then(|pair| u8::from_str_radix(pair, HEX_RADIX).ok())
    };
    if !hex.len().is_multiple_of(2) {
        return Err(Error::UnexpectedAnswer);
    }
    hex.as_bytes()
        .chunks(2)
        .map(byte)
        .collect::<Option<_>>()
        .ok_or(Error::UnexpectedAnswer)
}

fn refusal(status: StatusCode) -> Error {
    match status {
        StatusCode::FORBIDDEN => Error::AnonymousClosed,
        StatusCode::PAYLOAD_TOO_LARGE => Error::TooLarge,
        StatusCode::TOO_MANY_REQUESTS => Error::TooManyShares,
        status => Error::Status(status),
    }
}

pub fn send(
    server: &str,
    plaintext: &[u8],
    expires: Expiry,
    passphrase: Option<&str>,
) -> Result<String, Error> {
    let server = server.trim_end_matches('/');
    let identity = pli_crypto::generate_identity();
    let request = Client::new().post(format!("{server}/api/secrets?expires={}", expires.as_str()));
    let (request, ciphertext, prefix) = match passphrase {
        Some(passphrase) => {
            let token = pli_crypto::passphrase_token(&identity.secret, passphrase);
            let verifier = pli_crypto::token_verifier(token.as_bytes());
            let ciphertext =
                pli_crypto::encrypt_with_passphrase(&identity.public, passphrase, plaintext)?;
            (
                request.header(VERIFIER_HEADER, verifier),
                ciphertext,
                PROTECTED,
            )
        }
        None => (
            request,
            pli_crypto::encrypt(&identity.public, plaintext)?,
            "",
        ),
    };
    let response = request.body(ciphertext).send()?;
    if response.status() != StatusCode::CREATED {
        return Err(refusal(response.status()));
    }
    let id = response.text()?;
    Ok(format!(
        "{server}{SHARE_PATH}{id}#{prefix}{}",
        identity.secret
    ))
}

pub fn get(
    link: &Link,
    passphrase: Option<&str>,
    output: &mut impl Write,
) -> Result<Received, Error> {
    let token = passphrase
        .map(|passphrase| pli_crypto::passphrase_token(&link.key, passphrase))
        .unwrap_or_default();
    let response = Client::new()
        .post(format!("{}/api/secrets/{}/reveal", link.server, link.id))
        .body(token)
        .send()?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND if link.protected => return Err(Error::NotFound),
        StatusCode::NOT_FOUND => return download(link, output),
        StatusCode::GONE => return Err(Error::TooManyAttempts),
        StatusCode::FORBIDDEN if link.protected => return Err(Error::WrongPassphrase),
        StatusCode::FORBIDDEN => return Err(Error::DamagedLink),
        status => return Err(Error::Status(status)),
    }
    let ciphertext = response.bytes()?;
    let plaintext = match passphrase {
        Some(passphrase) => {
            pli_crypto::decrypt_with_passphrase(&link.key, passphrase, &ciphertext)?
        }
        None => pli_crypto::decrypt(&link.key, &ciphertext)?,
    };
    output.write_all(&plaintext)?;
    Ok(Received::Text)
}

fn download(link: &Link, output: &mut impl Write) -> Result<Received, Error> {
    let response = Client::new()
        .post(format!("{}/api/files/{}/download", link.server, link.id))
        .send()?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Err(Error::NotFound),
        status => return Err(Error::Status(status)),
    }
    let file: FileLink = response.json()?;
    let name = pli_crypto::decrypt(&link.key, &unhex(&file.name)?)?;
    let stored = Client::builder()
        .timeout(None)
        .build()?
        .get(&file.url)
        .send()?;
    if !stored.status().is_success() {
        return Err(Error::Status(stored.status()));
    }
    io::copy(&mut pli_crypto::decrypt_reader(&link.key, stored)?, output)?;
    Ok(Received::File {
        name: String::from_utf8_lossy(&name).into_owned(),
        left: file.left,
    })
}
