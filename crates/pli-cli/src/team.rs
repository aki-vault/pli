use crate::{Error, Expiry};
use reqwest::StatusCode;
use reqwest::blocking::{Client, RequestBuilder};
use serde::{Deserialize, Serialize};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const KEYCHAIN_SERVICE: &str = "pli";
const SCOPES: &str = "openid profile email offline_access";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEFAULT_POLL_SECONDS: u64 = 5;
const SLOW_DOWN_SECONDS: u64 = 5;
const EXPIRY_MARGIN_SECONDS: u64 = 60;
pub(crate) const REQUEST_PATH: &str = "/d/";

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: u64,
    pub token_endpoint: String,
    pub client_id: String,
}

pub trait Tokens {
    fn load(&self, server: &str) -> Result<Option<Session>, Error>;
    fn save(&self, server: &str, session: &Session) -> Result<(), Error>;
    fn delete(&self, server: &str) -> Result<(), Error>;
}

pub struct Keychain;

fn keychain_entry(server: &str) -> Result<keyring::Entry, Error> {
    keyring::Entry::new(KEYCHAIN_SERVICE, server).map_err(|e| Error::Keychain(e.to_string()))
}

impl Tokens for Keychain {
    fn load(&self, server: &str) -> Result<Option<Session>, Error> {
        match keychain_entry(server)?.get_password() {
            Ok(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|e| Error::Keychain(e.to_string())),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Keychain(e.to_string())),
        }
    }

    fn save(&self, server: &str, session: &Session) -> Result<(), Error> {
        let json = serde_json::to_string(session).map_err(|e| Error::Keychain(e.to_string()))?;
        keychain_entry(server)?
            .set_password(&json)
            .map_err(|e| Error::Keychain(e.to_string()))
    }

    fn delete(&self, server: &str) -> Result<(), Error> {
        match keychain_entry(server)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Error::Keychain(e.to_string())),
        }
    }
}

pub struct Verification {
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
}

#[derive(Deserialize)]
struct CliLogin {
    issuer: String,
    client_id: String,
}

#[derive(Deserialize)]
struct Discovery {
    token_endpoint: String,
    device_authorization_endpoint: Option<String>,
}

#[derive(Deserialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Granted {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct Refusal {
    error: String,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(crate) fn server_root(server: &str) -> &str {
    server.trim_end_matches('/')
}

fn session(granted: Granted, token_endpoint: &str, client_id: &str) -> Session {
    Session {
        access_token: granted.access_token,
        refresh_token: granted.refresh_token,
        expires_at: granted
            .expires_in
            .map_or(u64::MAX, |seconds| now() + seconds),
        token_endpoint: token_endpoint.to_string(),
        client_id: client_id.to_string(),
    }
}

fn discover(server: &str) -> Result<(CliLogin, Discovery), Error> {
    let response = Client::new().get(format!("{server}/api/oidc")).send()?;
    if response.status() == StatusCode::NOT_FOUND {
        return Err(Error::NoTeamLogin);
    }
    let login: CliLogin = response.error_for_status()?.json()?;
    let discovery: Discovery = Client::new()
        .get(format!(
            "{}/.well-known/openid-configuration",
            login.issuer.trim_end_matches('/')
        ))
        .send()?
        .error_for_status()?
        .json()?;
    Ok((login, discovery))
}

fn token_refusal(response: reqwest::blocking::Response) -> Result<String, Error> {
    let status = response.status();
    response
        .json::<Refusal>()
        .map(|refusal| refusal.error)
        .map_err(|_| Error::Status(status))
}

pub fn login(
    server: &str,
    tokens: &impl Tokens,
    show: impl FnOnce(&Verification),
) -> Result<(), Error> {
    let server = server_root(server);
    let (login, discovery) = discover(server)?;
    let endpoint = discovery
        .device_authorization_endpoint
        .ok_or_else(|| Error::Provider("no device flow".to_string()))?;
    let response = Client::new()
        .post(endpoint)
        .form(&[("client_id", login.client_id.as_str()), ("scope", SCOPES)])
        .send()?;
    if !response.status().is_success() {
        return Err(Error::Provider(token_refusal(response)?));
    }
    let device: DeviceAuthorization = response.json()?;
    show(&Verification {
        user_code: device.user_code.clone(),
        verification_uri: device.verification_uri.clone(),
        verification_uri_complete: device.verification_uri_complete.clone(),
    });
    let granted = poll(&discovery.token_endpoint, &login.client_id, &device)?;
    tokens.save(
        server,
        &session(granted, &discovery.token_endpoint, &login.client_id),
    )
}

fn poll(
    token_endpoint: &str,
    client_id: &str,
    device: &DeviceAuthorization,
) -> Result<Granted, Error> {
    let deadline = Instant::now() + Duration::from_secs(device.expires_in);
    let mut interval = device.interval.unwrap_or(DEFAULT_POLL_SECONDS);
    while Instant::now() < deadline {
        sleep(Duration::from_secs(interval));
        let sent = Client::new()
            .post(token_endpoint)
            .form(&[
                ("grant_type", DEVICE_GRANT),
                ("device_code", device.device_code.as_str()),
                ("client_id", client_id),
            ])
            .send();
        let response = match sent {
            Ok(response) => response,
            Err(e) if e.is_connect() || e.is_timeout() => {
                interval = interval.max(1) * 2;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if response.status().is_success() {
            return Ok(response.json()?);
        }
        match token_refusal(response)?.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += SLOW_DOWN_SECONDS,
            "access_denied" => return Err(Error::LoginDenied),
            "expired_token" => return Err(Error::LoginExpired),
            other => return Err(Error::Provider(other.to_string())),
        }
    }
    Err(Error::LoginExpired)
}

pub fn logout(server: &str, tokens: &impl Tokens) -> Result<(), Error> {
    tokens.delete(server_root(server))
}

pub struct Member<'a> {
    pub(crate) server: String,
    tokens: &'a dyn Tokens,
}

impl<'a> Member<'a> {
    pub fn new(server: &str, tokens: &'a dyn Tokens) -> Self {
        Member {
            server: server_root(server).to_string(),
            tokens,
        }
    }

    pub fn logged_in(server: &str, tokens: &'a dyn Tokens) -> Result<Option<Self>, Error> {
        let member = Member::new(server, tokens);
        Ok(tokens.load(&member.server)?.map(|_| member))
    }

    fn bearer(&self) -> Result<String, Error> {
        let session = self.tokens.load(&self.server)?.ok_or(Error::NotLoggedIn)?;
        if session.expires_at > now() + EXPIRY_MARGIN_SECONDS {
            return Ok(session.access_token);
        }
        let refresh_token = session
            .refresh_token
            .as_deref()
            .ok_or(Error::SessionExpired)?;
        let response = Client::new()
            .post(&session.token_endpoint)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", session.client_id.as_str()),
            ])
            .send()?;
        if !response.status().is_success() {
            return Err(Error::SessionExpired);
        }
        let granted: Granted = response.json()?;
        let renewed = Session {
            refresh_token: granted
                .refresh_token
                .clone()
                .or(session.refresh_token.clone()),
            ..self::session(granted, &session.token_endpoint, &session.client_id)
        };
        self.tokens.save(&self.server, &renewed)?;
        Ok(renewed.access_token)
    }

    pub(crate) fn authorize(&self, request: RequestBuilder) -> Result<RequestBuilder, Error> {
        Ok(request.bearer_auth(self.bearer()?))
    }
}

pub(crate) fn member_refusal(status: StatusCode) -> Error {
    match status {
        StatusCode::UNAUTHORIZED => Error::SessionExpired,
        StatusCode::FORBIDDEN => Error::NotAMember,
        StatusCode::NOT_FOUND => Error::NotFound,
        StatusCode::CONFLICT => Error::NoMemberKey,
        status => Error::Status(status),
    }
}

pub fn request(member: &Member, label: &str, expires: Expiry) -> Result<String, Error> {
    let request = Client::new()
        .post(format!("{}/api/requests", member.server))
        .query(&[("label", label), ("expires", expires.as_str())]);
    let response = member.authorize(request)?.send()?;
    if response.status() != StatusCode::CREATED {
        return Err(member_refusal(response.status()));
    }
    Ok(format!(
        "{}{REQUEST_PATH}{}",
        member.server,
        response.text()?
    ))
}
