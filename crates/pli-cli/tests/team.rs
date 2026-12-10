#[path = "../../pli-server/tests/support/provider.rs"]
mod provider;
#[path = "../../pli-server/tests/support/s3.rs"]
mod s3;
#[path = "support/serve.rs"]
mod serve;
#[path = "support/team.rs"]
mod team;

use pli_cli::{DropLink, Expiry, Link, Member, Received};
use provider::BOB;
use std::io::Cursor;
use team::{Memory, Team};

const MIB: usize = 1024 * 1024;

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn read(link: &str) -> (Received, Vec<u8>) {
    let mut output = Vec::new();
    let received = pli_cli::get(&Link::parse(link).unwrap(), None, &mut output).unwrap();
    (received, output)
}

#[test]
fn a_member_logs_in_from_the_terminal_and_asks_a_client_for_a_drop() {
    let team = Team::start();
    let tokens = Memory::default();
    team.give_key(BOB);

    team.log_in(&tokens, BOB);
    let link =
        pli_cli::request(&Member::new(&team.url, &tokens), "Accès FTP", Expiry::Week).unwrap();

    let id = link.strip_prefix(&format!("{}/d/", team.url)).unwrap();
    let page = reqwest::blocking::get(&link).unwrap().text().unwrap();
    assert!(!id.is_empty());
    assert!(page.contains("Accès FTP"));
}

#[test]
fn an_expired_session_renews_itself_with_its_refresh_token() {
    let team = Team::start();
    let tokens = Memory::default();
    team.give_key(BOB);
    team.log_in(&tokens, BOB);
    let stale = tokens.session(&team.url);
    team.provider.revoke(&stale.access_token);
    tokens.put(
        &team.url,
        pli_cli::Session {
            expires_at: 0,
            ..stale.clone()
        },
    );

    let link = pli_cli::request(&Member::new(&team.url, &tokens), "FTP", Expiry::Day);

    assert!(link.is_ok());
    let renewed = tokens.session(&team.url);
    assert_ne!(renewed.access_token, stale.access_token);
    assert_ne!(renewed.refresh_token, stale.refresh_token);
}

#[test]
fn a_session_whose_refresh_token_was_revoked_asks_for_a_new_login() {
    let team = Team::start();
    let tokens = Memory::default();
    team.log_in(&tokens, BOB);
    let stale = tokens.session(&team.url);
    tokens.put(
        &team.url,
        pli_cli::Session {
            expires_at: 0,
            refresh_token: Some("revoked".to_string()),
            ..stale
        },
    );

    let link = pli_cli::request(&Member::new(&team.url, &tokens), "FTP", Expiry::Day);

    assert!(matches!(link, Err(pli_cli::Error::SessionExpired)));
}

#[test]
fn a_logged_in_member_keeps_a_text_for_a_week() {
    let team = Team::start();
    let tokens = Memory::default();
    team.log_in(&tokens, BOB);

    let link = pli_cli::send_as(
        &Member::new(&team.url, &tokens),
        b"hunter2\n",
        Expiry::Week,
        None,
    )
    .unwrap();

    let (received, plaintext) = read(&link);
    assert!(matches!(received, Received::Text));
    assert_eq!(plaintext, b"hunter2\n");
}

#[test]
fn a_member_file_goes_up_in_parts_and_reads_back_with_its_name() {
    let team = Team::start();
    let tokens = Memory::default();
    team.log_in(&tokens, BOB);
    let content = sample(16 * MIB + 4321);

    let link = pli_cli::send_file(
        &Member::new(&team.url, &tokens),
        Cursor::new(content.clone()),
        "dump.sql.gz",
        Expiry::Week,
    )
    .unwrap();

    let (received, plaintext) = read(&link);
    assert!(matches!(received, Received::File { ref name, .. } if name == "dump.sql.gz"));
    assert!(plaintext == content);
}

const PASSPHRASE: &str = "correct horse battery staple";

fn read_drop(team: &Team, tokens: &Memory, link: &str, backup: &str) -> (Received, Vec<u8>) {
    let identity = pli_cli::unlock_key(backup, PASSPHRASE).unwrap();
    let drop = DropLink::parse(link).unwrap();
    let mut output = Vec::new();
    let received = pli_cli::get_drop(
        &Member::new(&team.url, tokens),
        &drop,
        &identity.secret,
        &mut output,
    )
    .unwrap();
    (received, output)
}

#[test]
fn a_member_reads_a_text_drop_with_the_key_imported_from_its_backup() {
    let team = Team::start();
    let tokens = Memory::default();
    let key = team.give_key(BOB);
    let backup = pli_crypto::encrypt_identity(&key.secret, PASSPHRASE).unwrap();
    team.log_in(&tokens, BOB);
    let link = pli_cli::request(&Member::new(&team.url, &tokens), "FTP", Expiry::Week).unwrap();
    team.drop_text(&link, &key, b"ftp://client:s3cret@ftp.example\n");

    let (received, plaintext) = read_drop(&team, &tokens, &link, &backup);

    assert!(matches!(received, Received::Text));
    assert_eq!(plaintext, b"ftp://client:s3cret@ftp.example\n");
}

#[test]
fn a_member_reads_a_file_drop_with_its_name() {
    let team = Team::start();
    let tokens = Memory::default();
    let key = team.give_key(BOB);
    let backup = pli_crypto::encrypt_identity(&key.secret, PASSPHRASE).unwrap();
    team.log_in(&tokens, BOB);
    let link = pli_cli::request(&Member::new(&team.url, &tokens), "Export", Expiry::Week).unwrap();
    let content = sample(3 * MIB + 77);
    team.drop_file(&link, &key, "export.csv", &content);

    let (received, plaintext) = read_drop(&team, &tokens, &link, &backup);

    assert!(matches!(received, Received::DroppedFile { ref name } if name == "export.csv"));
    assert!(plaintext == content);
}

#[test]
fn a_backup_opened_with_the_wrong_passphrase_is_refused() {
    let key = pli_crypto::generate_identity();
    let backup = pli_crypto::encrypt_identity(&key.secret, PASSPHRASE).unwrap();

    let imported = pli_cli::unlock_key(&backup, "not the passphrase");

    assert!(matches!(imported, Err(pli_cli::Error::UnreadableKey)));
}
