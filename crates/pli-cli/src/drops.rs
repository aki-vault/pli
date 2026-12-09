use crate::team::{REQUEST_PATH, member_refusal};
use crate::{Error, Member, Received, fetch_decrypted};
use pli_crypto::Identity;
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::io::Write;

pub struct DropLink {
    pub server: String,
    id: String,
}

impl DropLink {
    pub fn parse(link: &str) -> Option<DropLink> {
        let (server, id) = link
            .trim()
            .split_once('#')
            .map_or(link.trim(), |(address, _)| address)
            .rsplit_once(REQUEST_PATH)?;
        let is_id = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric());
        (is_id && server.contains("://")).then(|| DropLink {
            server: server.to_string(),
            id: id.to_string(),
        })
    }
}

#[derive(Deserialize)]
struct DropFile {
    url: String,
    name: String,
}

pub fn import_key(backup: &str, passphrase: &str) -> Result<Identity, Error> {
    pli_crypto::decrypt_identity(backup, passphrase).map_err(|_| Error::WrongPassphrase)
}

pub fn get_drop(
    member: &Member,
    drop: &DropLink,
    secret: &str,
    output: &mut impl Write,
) -> Result<Received, Error> {
    let api = format!("{}/api/requests/{}", member.server, drop.id);
    let text = member
        .authorize(Client::new().get(format!("{api}/drop")))?
        .send()?;
    match text.status() {
        StatusCode::OK => {
            output.write_all(&pli_crypto::decrypt(secret, &text.bytes()?)?)?;
            return Ok(Received::Text);
        }
        StatusCode::NOT_FOUND => {}
        status => return Err(member_refusal(status)),
    }
    let file = member
        .authorize(Client::new().get(format!("{api}/file")))?
        .send()?;
    if file.status() != StatusCode::OK {
        return Err(member_refusal(file.status()));
    }
    let file: DropFile = file.json()?;
    Ok(Received::DroppedFile {
        name: fetch_decrypted(&file.url, &file.name, secret, output)?,
    })
}
