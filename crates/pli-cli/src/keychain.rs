use crate::{Error, Session, Tokens};
use keyring_core::Entry;
use std::sync::LazyLock;

const SERVICE: &str = "pli";

pub struct Keychain;

static STORE: LazyLock<Result<(), String>> = LazyLock::new(choose_store);

#[cfg(target_os = "macos")]
fn choose_store() -> Result<(), String> {
    let store = apple_native_keyring_store::keychain::Store::new().map_err(|e| e.to_string())?;
    keyring_core::set_default_store(store);
    Ok(())
}

#[cfg(target_os = "linux")]
fn choose_store() -> Result<(), String> {
    if let Ok(store) = zbus_secret_service_keyring_store::Store::new() {
        keyring_core::set_default_store(store);
        if answers() {
            return Ok(());
        }
    }
    let store = linux_keyutils_keyring_store::Store::new().map_err(|e| e.to_string())?;
    keyring_core::set_default_store(store);
    Ok(())
}

#[cfg(target_os = "linux")]
fn answers() -> bool {
    Entry::new(SERVICE, "probe").is_ok_and(|entry| {
        matches!(
            entry.get_password(),
            Ok(_) | Err(keyring_core::Error::NoEntry)
        )
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn choose_store() -> Result<(), String> {
    Err("no system keychain on this platform".to_string())
}

fn failure(e: impl ToString) -> Error {
    Error::Keychain(e.to_string())
}

fn entry(server: &str) -> Result<Entry, Error> {
    STORE.as_ref().map_err(failure)?;
    Entry::new(SERVICE, server).map_err(failure)
}

impl Tokens for Keychain {
    fn load(&self, server: &str) -> Result<Option<Session>, Error> {
        match entry(server)?.get_password() {
            Ok(json) => serde_json::from_str(&json).map(Some).map_err(failure),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(failure(e)),
        }
    }

    fn save(&self, server: &str, session: &Session) -> Result<(), Error> {
        let json = serde_json::to_string(session).map_err(failure)?;
        entry(server)?.set_password(&json).map_err(failure)
    }

    fn delete(&self, server: &str) -> Result<(), Error> {
        match entry(server)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(failure(e)),
        }
    }
}
