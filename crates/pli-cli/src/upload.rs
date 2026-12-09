use crate::team::member_refusal;
use crate::{Error, Expiry, Member, SHARE_PATH};
use pli_crypto::StreamEncryptor;
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::io::Read;
use std::thread::sleep;
use std::time::Duration;

pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const PART_BYTES: usize = 16 * 1024 * 1024;
const UPLOAD_HEADER: &str = "Pli-Upload";
const ATTEMPTS: u32 = 5;
const FIRST_RETRY_SECONDS: u64 = 2;

#[derive(Deserialize)]
struct NewFile {
    id: String,
    token: String,
}

struct Upload {
    base: String,
    token: String,
}

enum Failure {
    Retry,
    Fatal(Error),
}

impl From<reqwest::Error> for Failure {
    fn from(e: reqwest::Error) -> Self {
        if e.is_builder() || e.is_decode() {
            Failure::Fatal(Error::Http(e))
        } else {
            Failure::Retry
        }
    }
}

fn read_part(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut part = Vec::with_capacity(PART_BYTES);
    input.take(PART_BYTES as u64).read_to_end(&mut part)?;
    Ok(part)
}

fn with_retries<T>(mut attempt: impl FnMut() -> Result<T, Failure>) -> Result<T, Error> {
    for failures in 0..ATTEMPTS {
        match attempt() {
            Ok(value) => return Ok(value),
            Err(Failure::Fatal(e)) => return Err(e),
            Err(Failure::Retry) => sleep(Duration::from_secs(FIRST_RETRY_SECONDS << failures)),
        }
    }
    Err(Error::UploadFailed)
}

impl Upload {
    fn send_part(&self, number: usize, body: &[u8]) -> Result<(), Error> {
        let client = Client::builder().timeout(None).build()?;
        with_retries(|| {
            let signed = client
                .post(format!("{}/parts/{number}", self.base))
                .query(&[("size", body.len())])
                .header(UPLOAD_HEADER, &self.token)
                .send()?;
            match signed.status() {
                status if status.is_server_error() => return Err(Failure::Retry),
                status if !status.is_success() => {
                    return Err(Failure::Fatal(Error::Status(status)));
                }
                _ => {}
            }
            let stored = client.put(signed.text()?).body(body.to_vec()).send()?;
            if !stored.status().is_success() {
                return Err(Failure::Retry);
            }
            Ok(())
        })
    }

    fn complete(&self, parts: usize) -> Result<(), Error> {
        with_retries(|| {
            let response = Client::new()
                .post(format!("{}/complete", self.base))
                .header(UPLOAD_HEADER, &self.token)
                .body(parts.to_string())
                .send()?;
            match response.status() {
                StatusCode::NO_CONTENT => Ok(()),
                StatusCode::PAYLOAD_TOO_LARGE => Err(Failure::Fatal(Error::FileTooLarge)),
                status if status.is_server_error() => Err(Failure::Retry),
                status => Err(Failure::Fatal(Error::Status(status))),
            }
        })
    }
}

fn send_parts(upload: &Upload, public_key: &str, mut input: impl Read) -> Result<usize, Error> {
    let mut encryptor = StreamEncryptor::new(public_key)?;
    let mut current = read_part(&mut input)?;
    let mut parts = 0;
    loop {
        let next = if current.len() == PART_BYTES {
            read_part(&mut input)?
        } else {
            Vec::new()
        };
        let mut ciphertext = encryptor.push(&current)?;
        if next.is_empty() {
            ciphertext.extend(encryptor.finish()?);
        }
        parts += 1;
        upload.send_part(parts, &ciphertext)?;
        if next.is_empty() {
            return Ok(parts);
        }
        current = next;
    }
}

pub fn send_file(
    member: &Member,
    input: impl Read,
    name: &str,
    expires: Expiry,
) -> Result<String, Error> {
    let identity = pli_crypto::generate_identity();
    let request = Client::new()
        .post(format!("{}/api/files", member.server))
        .query(&[("expires", expires.as_str())])
        .body(pli_crypto::encrypt(&identity.public, name.as_bytes())?);
    let response = member.authorize(request)?.send()?;
    if response.status() != StatusCode::CREATED {
        return Err(member_refusal(response.status()));
    }
    let file: NewFile = response.json()?;
    let upload = Upload {
        base: format!("{}/api/files/{}", member.server, file.id),
        token: file.token,
    };
    let parts = send_parts(&upload, &identity.public, input)?;
    upload.complete(parts)?;
    Ok(format!(
        "{}{SHARE_PATH}{}#{}",
        member.server, file.id, identity.secret
    ))
}
