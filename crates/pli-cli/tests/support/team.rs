#![allow(dead_code)]

use crate::provider::{Account, CLIENT_ID, Provider, TEAM_GROUP};
use crate::s3::{BUCKET, FakeS3};
use crate::serve::serve;
use pli_cli::{Error, Session, Tokens};
use pli_crypto::Identity;
use pli_server::{Anonymous, Oidc, OidcConfig, Site, Storage, StorageConfig, Store, app};
use reqwest::blocking::Client;
use std::cell::RefCell;
use std::collections::HashMap;
use tempfile::TempDir;
use tokio::runtime::Runtime;

pub struct Team {
    _dir: TempDir,
    _runtime: Runtime,
    pub url: String,
    pub provider: Provider,
    pub s3: FakeS3,
    pub rescue: Identity,
}

impl Team {
    pub fn start() -> Self {
        let runtime = Runtime::new().unwrap();
        let dir = TempDir::new().unwrap();
        let rescue = pli_crypto::generate_identity();
        let (provider, s3) =
            runtime.block_on(async { (Provider::start().await, FakeS3::start().await) });
        let oidc = runtime
            .block_on(Oidc::discover(OidcConfig {
                issuer: provider.url.clone(),
                client_id: CLIENT_ID.to_string(),
                client_secret: None,
                public_url: "https://vault.example".to_string(),
                group: TEAM_GROUP.to_string(),
                admin_group: None,
                rescue_key: rescue.public.clone(),
            }))
            .unwrap();
        let storage = Storage::new(StorageConfig {
            endpoint: s3.endpoint.clone(),
            bucket: BUCKET.to_string(),
            region: "us-east-1".to_string(),
            access_key: "pli".to_string(),
            secret_key: "pli-secret".to_string(),
        })
        .unwrap();
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let routes = app(
            store,
            dir.path(),
            Site::default(),
            Some(oidc),
            None,
            Anonymous::default(),
            Default::default(),
            Some(storage),
        );
        let url = serve(|_| routes);
        Team {
            _dir: dir,
            _runtime: runtime,
            url,
            provider,
            s3,
            rescue,
        }
    }

    pub fn log_in(&self, tokens: &Memory, account: Account) {
        pli_cli::login(&self.url, tokens, |code| {
            self.provider.approve(&code.user_code, account)
        })
        .unwrap();
    }

    pub fn give_key(&self, account: Account) -> Identity {
        let identity = pli_crypto::generate_identity();
        let status = Client::new()
            .put(format!("{}/api/key", self.url))
            .bearer_auth(self.provider.access_token(account))
            .body(identity.public.clone())
            .send()
            .unwrap()
            .status();
        assert!(status.is_success(), "key refused: {status}");
        identity
    }
}

impl Team {
    fn recipients<'a>(&'a self, member: &'a Identity) -> [&'a str; 2] {
        [member.public.as_str(), self.rescue.public.as_str()]
    }

    pub fn drop_text(&self, link: &str, member: &Identity, text: &[u8]) {
        let ciphertext = pli_crypto::encrypt_for(&self.recipients(member), text).unwrap();
        let status = Client::new()
            .post(format!("{}/drop", drop_api(link)))
            .body(ciphertext)
            .send()
            .unwrap()
            .status();
        assert!(status.is_success(), "drop refused: {status}");
    }

    pub fn drop_file(&self, link: &str, member: &Identity, name: &str, content: &[u8]) {
        let api = drop_api(link);
        let recipients = self.recipients(member);
        let mut encryptor = pli_crypto::StreamEncryptor::for_recipients(&recipients).unwrap();
        let mut ciphertext = encryptor.push(content).unwrap();
        ciphertext.extend(encryptor.finish().unwrap());
        let client = Client::new();
        let started: serde_json::Value = client
            .post(format!("{api}/file"))
            .body(pli_crypto::encrypt_for(&recipients, name.as_bytes()).unwrap())
            .send()
            .unwrap()
            .json()
            .unwrap();
        let token = started["token"].as_str().unwrap();
        let part_url = client
            .post(format!("{api}/parts/1?size={}", ciphertext.len()))
            .header("Pli-Upload", token)
            .send()
            .unwrap()
            .text()
            .unwrap();
        assert!(
            client
                .put(part_url)
                .body(ciphertext)
                .send()
                .unwrap()
                .status()
                .is_success()
        );
        let completed = client
            .post(format!("{api}/complete"))
            .header("Pli-Upload", token)
            .body("1")
            .send()
            .unwrap()
            .status();
        assert!(completed.is_success(), "file drop refused: {completed}");
    }
}

fn drop_api(link: &str) -> String {
    link.replacen("/d/", "/api/requests/", 1)
}

#[derive(Default)]
pub struct Memory(RefCell<HashMap<String, Session>>);

impl Memory {
    pub fn session(&self, server: &str) -> Session {
        self.0.borrow()[server].clone()
    }

    pub fn put(&self, server: &str, session: Session) {
        self.0.borrow_mut().insert(server.to_string(), session);
    }
}

impl Tokens for Memory {
    fn load(&self, server: &str) -> Result<Option<Session>, Error> {
        Ok(self.0.borrow().get(server).cloned())
    }

    fn save(&self, server: &str, session: &Session) -> Result<(), Error> {
        self.put(server, session.clone());
        Ok(())
    }

    fn delete(&self, server: &str) -> Result<(), Error> {
        self.0.borrow_mut().remove(server);
        Ok(())
    }
}
