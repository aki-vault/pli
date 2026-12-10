mod en;
mod fr;

use axum::http::HeaderMap;
use axum::http::header::ACCEPT_LANGUAGE;
use serde::Serialize;
use std::str::FromStr;

const LANGUAGE_COOKIE: &str = "lang";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Fr,
    En,
}

pub struct Messages {
    pub native_name: &'static str,
    pub language_label: &'static str,
    pub secret_label: &'static str,
    pub password_length: &'static str,
    pub generate_password: &'static str,
    pub expiration: &'static str,
    pub one_hour: &'static str,
    pub one_day: &'static str,
    pub one_week: &'static str,
    pub protect: &'static str,
    pub passphrase: &'static str,
    pub passphrase_note: &'static str,
    pub create_link: &'static str,
    pub encrypted_note: &'static str,
    pub link_label: &'static str,
    pub passphrase_reminder: &'static str,
    pub one_time_note: &'static str,
    pub share_another: &'static str,
    pub share_title: &'static str,
    pub link_ready: &'static str,
    pub received_title: &'static str,
    pub copy: &'static str,
    pub copied: &'static str,
    pub received: &'static str,
    pub show_secret: &'static str,
    pub secret: &'static str,
    pub destroyed_note: &'static str,
    pub log_in: &'static str,
    pub log_out: &'static str,
    pub my_shares: &'static str,
    pub no_shares: &'static str,
    pub share_id: &'static str,
    pub created: &'static str,
    pub expires: &'static str,
    pub status: &'static str,
    pub waiting: &'static str,
    pub read: &'static str,
    pub expired: &'static str,
    pub destroyed: &'static str,
    pub label: &'static str,
    pub anonymous_closed: &'static str,
    pub sent_anonymously: &'static str,
    pub report_abuse: &'static str,
    pub delete_label: &'static str,
    pub delete: &'static str,
    pub kind_text: &'static str,
    pub kind_file: &'static str,
    pub file_label: &'static str,
    pub dump_warning: &'static str,
    pub downloads_note: &'static str,
    pub file_received_title: &'static str,
    pub file_received: &'static str,
    pub file_received_once: &'static str,
    pub download_once_note: &'static str,
    pub download_file: &'static str,
    pub mail_read_subject: &'static str,
    pub mail_read_body: &'static str,
    pub mail_expired_subject: &'static str,
    pub mail_expired_body: &'static str,
    pub mail_destroyed_subject: &'static str,
    pub mail_destroyed_body: &'static str,
    pub mail_received_subject: &'static str,
    pub mail_received_body: &'static str,
    pub my_key: &'static str,
    pub key_intro: &'static str,
    pub public_key: &'static str,
    pub passphrase_again: &'static str,
    pub key_passphrase_note: &'static str,
    pub create_key: &'static str,
    pub backup_label: &'static str,
    pub backup_note: &'static str,
    pub import_note: &'static str,
    pub import_key: &'static str,
    pub regenerate: &'static str,
    pub regenerate_warning: &'static str,
    pub regenerate_confirm: &'static str,
    pub drop_title: &'static str,
    pub drop_intro: &'static str,
    pub drop_for: &'static str,
    pub drop_send: &'static str,
    pub drop_done_title: &'static str,
    pub drop_done: &'static str,
    pub drop_closed: &'static str,
    pub drop_file_label: &'static str,
    pub my_requests: &'static str,
    pub requests_intro: &'static str,
    pub request_label: &'static str,
    pub create_request: &'static str,
    pub request_ready: &'static str,
    pub request_ready_note: &'static str,
    pub no_requests: &'static str,
    pub received_status: &'static str,
    pub readable_until: &'static str,
    pub read_drop: &'static str,
    pub delete_request: &'static str,
    pub unlock_note: &'static str,
    pub unlock: &'static str,
    pub drop_label: &'static str,
    pub script: ScriptMessages,
}

#[derive(Serialize)]
pub struct ScriptMessages {
    pub create_failed: &'static str,
    pub password_failed: &'static str,
    pub damaged_link: &'static str,
    pub enter_passphrase: &'static str,
    pub wrong_passphrase: &'static str,
    pub too_many_attempts: &'static str,
    pub not_found: &'static str,
    pub decrypt_failed: &'static str,
    pub unreadable_destroyed: &'static str,
    pub anonymous_closed: &'static str,
    pub too_long: &'static str,
    pub too_many_shares: &'static str,
    pub deleted: &'static str,
    pub delete_missing: &'static str,
    pub delete_failed: &'static str,
    pub upload_failed: &'static str,
    pub file_too_large: &'static str,
    pub anonymous_file_too_large: &'static str,
    pub storage_full: &'static str,
    pub downloaded: &'static str,
    pub download_failed: &'static str,
    pub file_not_found: &'static str,
    pub uploading: &'static str,
    pub upload_retrying: &'static str,
    pub downloading: &'static str,
    pub browser_unsupported: &'static str,
    pub passphrases_differ: &'static str,
    pub key_failed: &'static str,
    pub key_conflict: &'static str,
    pub key_not_stored: &'static str,
    pub import_failed: &'static str,
    pub import_other_key: &'static str,
    pub drop_failed: &'static str,
    pub request_failed: &'static str,
    pub key_missing: &'static str,
    pub no_local_key: &'static str,
    pub drop_unreadable: &'static str,
    pub read_failed: &'static str,
    pub confirm_delete: &'static str,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::Fr, Language::En];

    pub fn code(self) -> &'static str {
        match self {
            Language::Fr => "fr",
            Language::En => "en",
        }
    }

    pub fn messages(self) -> &'static Messages {
        match self {
            Language::Fr => &fr::MESSAGES,
            Language::En => &en::MESSAGES,
        }
    }

    pub fn negotiate(headers: &HeaderMap, default: Language) -> Language {
        chosen(headers)
            .or_else(|| preferred(headers))
            .unwrap_or(default)
    }
}

impl FromStr for Language {
    type Err = String;

    fn from_str(code: &str) -> Result<Self, Self::Err> {
        Language::ALL
            .into_iter()
            .find(|language| language.code().eq_ignore_ascii_case(code.trim()))
            .ok_or_else(|| format!("unsupported language: {code}"))
    }
}

fn chosen(headers: &HeaderMap) -> Option<Language> {
    crate::cookie(headers, LANGUAGE_COOKIE)?.parse().ok()
}

fn preferred(headers: &HeaderMap) -> Option<Language> {
    let header = headers.get(ACCEPT_LANGUAGE)?.to_str().ok()?;
    header
        .split(',')
        .filter_map(weighted_language)
        .fold(None, |best, (language, quality)| match best {
            Some((_, best_quality)) if best_quality >= quality => best,
            _ => Some((language, quality)),
        })
        .map(|(language, _)| language)
}

fn weighted_language(entry: &str) -> Option<(Language, f32)> {
    let mut parts = entry.split(';');
    let tag = parts.next()?.trim();
    let language = tag.split('-').next()?.parse().ok()?;
    let quality = match parts.find_map(|part| part.trim().strip_prefix("q=")) {
        Some(q) => q.trim().parse().ok()?,
        None => 1.0,
    };
    (quality > 0.0 && quality <= 1.0).then_some((language, quality))
}
