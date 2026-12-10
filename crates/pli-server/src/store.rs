use crate::Language;
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FAILURES: i64 = 5;
const OUTCOME_READ: &str = "read";
const OUTCOME_DESTROYED: &str = "destroyed";
const OUTCOME_EXPIRED: &str = "expired";
const JOURNAL_SECONDS: i64 = 90 * 86_400;
const NOTICE_COLUMNS: &str = "email, COALESCE(label, id), language, created_at, outcome_at";
pub(crate) const FILE_DOWNLOADS: i64 = 3;
const UPLOADS_SCHEMA: i64 = 1;
const DROP_FILES_SCHEMA: i64 = 2;
pub(crate) const DROP_KEPT_SECONDS: i64 = 7 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareStatus {
    Waiting,
    Read,
    Expired,
    Destroyed,
}

#[derive(Debug)]
pub struct Share {
    pub id: String,
    pub label: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub status: ShareStatus,
    pub changed_at: Option<i64>,
}

pub struct Entry<'a> {
    pub owner: &'a str,
    pub email: Option<&'a str>,
    pub label: Option<&'a str>,
    pub language: Language,
}

pub(crate) struct Request {
    pub(crate) id: String,
    pub(crate) label: Option<String>,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) received_at: Option<i64>,
    pub(crate) destroyed_at: Option<i64>,
    pub(crate) size: Option<i64>,
}

pub(crate) struct Member {
    pub(crate) subject: String,
    pub(crate) email: Option<String>,
    pub(crate) admin: bool,
}

pub(crate) struct Notice {
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) language: Language,
    pub(crate) created_at: i64,
    pub(crate) at: i64,
}

pub(crate) struct Download {
    pub(crate) name: Vec<u8>,
    pub(crate) left: i64,
    pub(crate) notice: Option<Notice>,
}

pub(crate) enum Upload {
    Pending {
        upload_id: String,
        size: Option<i64>,
    },
    Finished,
}

pub(crate) enum Sender<'a> {
    Team(Entry<'a>),
    Anonymous {
        size: i64,
        stored_cap: i64,
        upload_until: i64,
    },
}

pub(crate) enum Reveal {
    Released(Vec<u8>, Option<Notice>),
    Missing,
    Refused,
    Destroyed(Option<Notice>),
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is set before 1970")
        .as_secs() as i64
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA journal_mode = MEMORY;
             CREATE TABLE IF NOT EXISTS secrets (
                 id TEXT PRIMARY KEY,
                 ciphertext BLOB NOT NULL,
                 expires_at INTEGER NOT NULL,
                 verifier TEXT,
                 failures INTEGER NOT NULL DEFAULT 0
             ) STRICT;
             CREATE TABLE IF NOT EXISTS sessions (
                 verifier TEXT PRIMARY KEY,
                 subject TEXT NOT NULL,
                 email TEXT,
                 admin INTEGER NOT NULL DEFAULT 0,
                 expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS shares (
                 id TEXT PRIMARY KEY,
                 owner TEXT NOT NULL,
                 email TEXT,
                 label TEXT,
                 language TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 outcome TEXT CHECK (outcome IN ('read', 'destroyed', 'expired')),
                 outcome_at INTEGER
             ) STRICT;
             CREATE INDEX IF NOT EXISTS shares_by_owner ON shares (owner, created_at);
             CREATE TABLE IF NOT EXISTS files (
                 id TEXT PRIMARY KEY,
                 name BLOB NOT NULL,
                 expires_at INTEGER NOT NULL,
                 downloads_left INTEGER NOT NULL,
                 released_until INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS requests (
                 id TEXT PRIMARY KEY,
                 owner TEXT NOT NULL,
                 email TEXT,
                 label TEXT,
                 language TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 received_at INTEGER,
                 ciphertext BLOB,
                 destroyed_at INTEGER
             ) STRICT;
             CREATE INDEX IF NOT EXISTS requests_by_owner ON requests (owner, created_at);
             CREATE TABLE IF NOT EXISTS member_keys (
                 subject TEXT PRIMARY KEY,
                 public_key TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             ) STRICT;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version < UPLOADS_SCHEMA {
            let migration = conn.unchecked_transaction()?;
            migration.execute_batch(
                "ALTER TABLE files ADD COLUMN upload_id TEXT;
                 ALTER TABLE files ADD COLUMN upload_verifier TEXT;
                 ALTER TABLE files ADD COLUMN size INTEGER;",
            )?;
            migration.pragma_update(None, "user_version", UPLOADS_SCHEMA)?;
            migration.commit()?;
        }
        if version < DROP_FILES_SCHEMA {
            let migration = conn.unchecked_transaction()?;
            migration.execute_batch(
                "ALTER TABLE requests ADD COLUMN name BLOB;
                 ALTER TABLE requests ADD COLUMN upload_id TEXT;
                 ALTER TABLE requests ADD COLUMN upload_verifier TEXT;
                 ALTER TABLE requests ADD COLUMN size INTEGER;",
            )?;
            migration.pragma_update(None, "user_version", DROP_FILES_SCHEMA)?;
            migration.commit()?;
        }
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn insert(
        &self,
        id: &str,
        ciphertext: &[u8],
        now: i64,
        expires_at: i64,
        verifier: Option<&str>,
        entry: &Entry,
    ) -> rusqlite::Result<()> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        insert_secret(&transaction, id, ciphertext, expires_at, verifier)?;
        journal(&transaction, id, now, expires_at, entry)?;
        transaction.commit()
    }

    pub(crate) fn insert_anonymous(
        &self,
        id: &str,
        ciphertext: &[u8],
        expires_at: i64,
        verifier: Option<&str>,
        stored_cap: i64,
    ) -> rusqlite::Result<bool> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        if anonymous_stored(&transaction)? + ciphertext.len() as i64 > stored_cap {
            return Ok(false);
        }
        insert_secret(&transaction, id, ciphertext, expires_at, verifier)?;
        transaction.commit()?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_file(
        &self,
        id: &str,
        name: &[u8],
        upload_id: &str,
        upload_verifier: &str,
        now: i64,
        expires_at: i64,
        sender: &Sender,
    ) -> rusqlite::Result<bool> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        let (downloads, size, released_until) = match sender {
            Sender::Team(_) => (FILE_DOWNLOADS, None, now),
            Sender::Anonymous {
                size,
                stored_cap,
                upload_until,
            } => {
                if anonymous_stored(&transaction)? + size > *stored_cap {
                    return Ok(false);
                }
                (1, Some(*size), *upload_until)
            }
        };
        transaction.execute(
            "INSERT INTO files
                 (id, name, expires_at, downloads_left, released_until, upload_id, upload_verifier,
                  size)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                name,
                expires_at,
                downloads,
                released_until,
                upload_id,
                upload_verifier,
                size
            ],
        )?;
        if let Sender::Team(entry) = sender {
            journal(&transaction, id, now, expires_at, entry)?;
        }
        transaction.commit()?;
        Ok(true)
    }

    pub(crate) fn upload(
        &self,
        id: &str,
        upload_verifier: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Upload>> {
        let upload: Option<(Option<String>, Option<i64>)> = self
            .conn()
            .query_row(
                "SELECT upload_id, size FROM files
                 WHERE id = ?1 AND upload_verifier = ?2
                   AND downloads_left > 0 AND expires_at > ?3",
                params![id, upload_verifier, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(upload.map(|(upload_id, size)| match upload_id {
            Some(upload_id) => Upload::Pending { upload_id, size },
            None => Upload::Finished,
        }))
    }

    pub(crate) fn finish_upload(&self, id: &str, size: i64) -> rusqlite::Result<()> {
        self.conn().execute(
            "UPDATE files SET upload_id = NULL, size = ?2 WHERE id = ?1",
            params![id, size],
        )?;
        Ok(())
    }

    pub(crate) fn take_download(
        &self,
        id: &str,
        now: i64,
        released_until: i64,
    ) -> rusqlite::Result<Option<Download>> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        let taken: Option<(Vec<u8>, i64)> = transaction
            .query_row(
                "UPDATE files SET downloads_left = downloads_left - 1, released_until = ?3
                 WHERE id = ?1 AND downloads_left > 0 AND expires_at > ?2 AND upload_id IS NULL
                 RETURNING name, downloads_left",
                params![id, now, released_until],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((name, left)) = taken else {
            return Ok(None);
        };
        let first_download = left == FILE_DOWNLOADS - 1;
        let notice = if first_download {
            record_outcome(&transaction, id, OUTCOME_READ, now)?
        } else {
            None
        };
        transaction.commit()?;
        Ok(Some(Download { name, left, notice }))
    }

    pub(crate) fn take(
        &self,
        id: &str,
        now: i64,
        verifier: Option<&str>,
    ) -> rusqlite::Result<Reveal> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        let released = transaction
            .query_row(
                "DELETE FROM secrets WHERE id = ?1 AND expires_at > ?2
                 AND (verifier IS NULL OR verifier = ?3) RETURNING ciphertext",
                params![id, now, verifier],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(ciphertext) = released {
            let notice = record_outcome(&transaction, id, OUTCOME_READ, now)?;
            transaction.commit()?;
            return Ok(Reveal::Released(ciphertext, notice));
        }
        let failures: Option<i64> = transaction
            .query_row(
                "UPDATE secrets SET failures = failures + 1 WHERE id = ?1 AND expires_at > ?2
                 RETURNING failures",
                params![id, now],
                |row| row.get(0),
            )
            .optional()?;
        let reveal = match failures {
            None => Reveal::Missing,
            Some(n) if n >= MAX_FAILURES => {
                transaction.execute("DELETE FROM secrets WHERE id = ?1", params![id])?;
                Reveal::Destroyed(record_outcome(&transaction, id, OUTCOME_DESTROYED, now)?)
            }
            Some(_) => Reveal::Refused,
        };
        transaction.commit()?;
        Ok(reveal)
    }

    pub(crate) fn remove(&self, id: &str, now: i64) -> rusqlite::Result<bool> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        let secret_removed =
            transaction.execute("DELETE FROM secrets WHERE id = ?1", params![id])? > 0;
        let file_closed = transaction.execute(
            "UPDATE files SET downloads_left = 0 WHERE id = ?1 AND downloads_left > 0",
            params![id],
        )? > 0;
        let removed = secret_removed || file_closed;
        if removed {
            record_outcome(&transaction, id, OUTCOME_DESTROYED, now)?;
        }
        transaction.commit()?;
        Ok(removed)
    }

    pub(crate) fn is_anonymous(&self, id: &str) -> rusqlite::Result<bool> {
        self.conn().query_row(
            "SELECT (EXISTS (SELECT 1 FROM secrets WHERE id = ?1)
                     OR EXISTS (SELECT 1 FROM files WHERE id = ?1))
             AND NOT EXISTS (SELECT 1 FROM shares WHERE id = ?1)",
            params![id],
            |row| row.get(0),
        )
    }

    pub(crate) fn file_size(&self, id: &str) -> rusqlite::Result<Option<Option<i64>>> {
        self.conn()
            .query_row("SELECT size FROM files WHERE id = ?1", params![id], |row| {
                row.get(0)
            })
            .optional()
    }

    pub(crate) fn stale_files(&self, now: i64) -> rusqlite::Result<Vec<(String, Option<String>)>> {
        let conn = self.conn();
        let mut statement = conn.prepare(
            "SELECT id, upload_id FROM files
             WHERE released_until <= ?1
               AND (downloads_left = 0 OR expires_at <= ?1
                    OR (upload_id IS NOT NULL AND size IS NOT NULL))",
        )?;
        statement
            .query_map(params![now], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    }

    pub(crate) fn forget_file(&self, id: &str) -> rusqlite::Result<()> {
        self.conn()
            .execute("DELETE FROM files WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub(crate) fn stale_drops(&self, now: i64) -> rusqlite::Result<Vec<(String, Option<String>)>> {
        let conn = self.conn();
        let mut statement = conn.prepare(
            "SELECT id, upload_id FROM requests
             WHERE name IS NOT NULL
               AND (destroyed_at IS NOT NULL
                    OR (received_at IS NULL AND expires_at <= ?1)
                    OR (received_at IS NOT NULL AND upload_id IS NOT NULL))",
        )?;
        statement
            .query_map(params![now], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    }

    pub(crate) fn forget_drop_file(&self, id: &str) -> rusqlite::Result<()> {
        self.conn().execute(
            "UPDATE requests SET name = NULL, upload_id = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub(crate) fn purge_expired(&self, now: i64) -> rusqlite::Result<(usize, Vec<Notice>)> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        transaction.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
        transaction.execute(
            "DELETE FROM shares WHERE created_at <= ?1",
            params![now - JOURNAL_SECONDS],
        )?;
        transaction.execute(
            "DELETE FROM requests WHERE created_at <= ?1 AND name IS NULL",
            params![now - JOURNAL_SECONDS],
        )?;
        transaction.execute(
            "UPDATE requests SET ciphertext = NULL, destroyed_at = received_at + ?2
             WHERE destroyed_at IS NULL AND received_at <= ?1 - ?2",
            params![now, DROP_KEPT_SECONDS],
        )?;
        let unread = transaction
            .prepare(&format!(
                "UPDATE shares SET outcome = '{OUTCOME_EXPIRED}', outcome_at = expires_at
                 WHERE outcome IS NULL AND expires_at <= ?1 RETURNING {NOTICE_COLUMNS}"
            ))?
            .query_map(params![now], notice)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let secrets =
            transaction.execute("DELETE FROM secrets WHERE expires_at <= ?1", params![now])?;
        transaction.commit()?;
        Ok((secrets, unread.into_iter().flatten().collect()))
    }

    pub fn shares(&self, owner: &str, now: i64) -> rusqlite::Result<Vec<Share>> {
        let conn = self.conn();
        let mut statement = conn.prepare(
            "SELECT id, label, created_at, expires_at, outcome, outcome_at FROM shares
             WHERE owner = ?1 ORDER BY created_at DESC, id",
        )?;
        statement
            .query_map(params![owner], |row| {
                let expires_at: i64 = row.get(3)?;
                let outcome: Option<String> = row.get(4)?;
                let status = match outcome.as_deref() {
                    Some(OUTCOME_READ) => ShareStatus::Read,
                    Some(OUTCOME_EXPIRED) => ShareStatus::Expired,
                    Some(_) => ShareStatus::Destroyed,
                    None if expires_at <= now => ShareStatus::Expired,
                    None => ShareStatus::Waiting,
                };
                Ok(Share {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at,
                    status,
                    changed_at: row.get(5)?,
                })
            })?
            .collect()
    }

    pub(crate) fn open_session(
        &self,
        verifier: &str,
        member: &Member,
        expires_at: i64,
    ) -> rusqlite::Result<()> {
        self.conn().execute(
            "INSERT INTO sessions (verifier, subject, email, admin, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                verifier,
                member.subject,
                member.email,
                member.admin,
                expires_at
            ],
        )?;
        Ok(())
    }

    pub(crate) fn session(&self, verifier: &str, now: i64) -> rusqlite::Result<Option<Member>> {
        self.conn()
            .query_row(
                "SELECT subject, email, admin FROM sessions WHERE verifier = ?1 AND expires_at > ?2",
                params![verifier, now],
                |row| {
                    Ok(Member {
                        subject: row.get(0)?,
                        email: row.get(1)?,
                        admin: row.get(2)?,
                    })
                },
            )
            .optional()
    }

    pub(crate) fn member_key(&self, subject: &str) -> rusqlite::Result<Option<String>> {
        self.conn()
            .query_row(
                "SELECT public_key FROM member_keys WHERE subject = ?1",
                params![subject],
                |row| row.get(0),
            )
            .optional()
    }

    pub(crate) fn set_member_key(
        &self,
        subject: &str,
        public_key: &str,
        replace: bool,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let changed = self.conn().execute(
            "INSERT INTO member_keys (subject, public_key, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (subject) DO UPDATE
             SET public_key = excluded.public_key, created_at = excluded.created_at
             WHERE ?4 OR public_key = excluded.public_key",
            params![subject, public_key, now, replace],
        )?;
        Ok(changed == 1)
    }

    pub(crate) fn insert_request(
        &self,
        id: &str,
        entry: &Entry,
        now: i64,
        expires_at: i64,
    ) -> rusqlite::Result<()> {
        self.conn().execute(
            "INSERT INTO requests (id, owner, email, label, language, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                entry.owner,
                entry.email,
                entry.label,
                entry.language.code(),
                now,
                expires_at
            ],
        )?;
        Ok(())
    }

    pub(crate) fn fill_request(
        &self,
        id: &str,
        ciphertext: &[u8],
        now: i64,
    ) -> rusqlite::Result<Option<Option<Notice>>> {
        self.conn()
            .query_row(
                "UPDATE requests SET ciphertext = ?2, received_at = ?3
                 WHERE id = ?1 AND received_at IS NULL AND destroyed_at IS NULL
                   AND expires_at > ?3
                 RETURNING email, COALESCE(label, id), language, created_at, received_at",
                params![id, ciphertext, now],
                notice,
            )
            .optional()
    }

    pub(crate) fn requests(&self, owner: &str) -> rusqlite::Result<Vec<Request>> {
        let conn = self.conn();
        let mut statement = conn.prepare(
            "SELECT id, label, created_at, expires_at, received_at, destroyed_at, size
             FROM requests WHERE owner = ?1 ORDER BY created_at DESC, id",
        )?;
        statement
            .query_map(params![owner], |row| {
                Ok(Request {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at: row.get(3)?,
                    received_at: row.get(4)?,
                    destroyed_at: row.get(5)?,
                    size: row.get(6)?,
                })
            })?
            .collect()
    }

    pub(crate) fn open_request(
        &self,
        id: &str,
        now: i64,
    ) -> rusqlite::Result<Option<(Option<String>, String)>> {
        self.conn()
            .query_row(
                "SELECT requests.label, member_keys.public_key FROM requests
                 JOIN member_keys ON member_keys.subject = requests.owner
                 WHERE requests.id = ?1 AND received_at IS NULL AND destroyed_at IS NULL
                   AND expires_at > ?2",
                params![id, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
    }

    pub(crate) fn request_drop(
        &self,
        id: &str,
        owner: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn()
            .query_row(
                "SELECT ciphertext FROM requests
                 WHERE id = ?1 AND owner = ?2 AND ciphertext IS NOT NULL AND received_at > ?3",
                params![id, owner, now - DROP_KEPT_SECONDS],
                |row| row.get(0),
            )
            .optional()
    }

    pub(crate) fn start_drop_upload(
        &self,
        id: &str,
        name: &[u8],
        upload_id: &str,
        upload_verifier: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Option<String>>> {
        let conn = self.conn();
        let transaction = conn.unchecked_transaction()?;
        let previous: Option<Option<String>> = transaction
            .query_row(
                "SELECT upload_id FROM requests
                 WHERE id = ?1 AND received_at IS NULL AND destroyed_at IS NULL
                   AND expires_at > ?2",
                params![id, now],
                |row| row.get(0),
            )
            .optional()?;
        if previous.is_some() {
            transaction.execute(
                "UPDATE requests SET name = ?2, upload_id = ?3, upload_verifier = ?4
                 WHERE id = ?1",
                params![id, name, upload_id, upload_verifier],
            )?;
        }
        transaction.commit()?;
        Ok(previous)
    }

    pub(crate) fn drop_file_upload(
        &self,
        id: &str,
        upload_verifier: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Upload>> {
        let upload: Option<Option<String>> = self
            .conn()
            .query_row(
                "SELECT upload_id FROM requests
                 WHERE id = ?1 AND upload_verifier = ?2 AND destroyed_at IS NULL
                   AND ((received_at IS NULL AND upload_id IS NOT NULL AND expires_at > ?3)
                        OR (received_at IS NOT NULL AND upload_id IS NULL AND size IS NOT NULL))",
                params![id, upload_verifier, now],
                |row| row.get(0),
            )
            .optional()?;
        Ok(upload.map(|upload_id| match upload_id {
            Some(upload_id) => Upload::Pending {
                upload_id,
                size: None,
            },
            None => Upload::Finished,
        }))
    }

    pub(crate) fn receive_drop_file(
        &self,
        id: &str,
        upload_verifier: &str,
        size: i64,
        now: i64,
    ) -> rusqlite::Result<Option<Option<Notice>>> {
        self.conn()
            .query_row(
                "UPDATE requests SET upload_id = NULL, size = ?3, received_at = ?4
                 WHERE id = ?1 AND upload_verifier = ?2 AND received_at IS NULL
                   AND destroyed_at IS NULL
                 RETURNING email, COALESCE(label, id), language, created_at, received_at",
                params![id, upload_verifier, size, now],
                notice,
            )
            .optional()
    }

    pub(crate) fn dropped_file_name(
        &self,
        id: &str,
        owner: &str,
        now: i64,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn()
            .query_row(
                "SELECT name FROM requests
                 WHERE id = ?1 AND owner = ?2 AND size IS NOT NULL AND destroyed_at IS NULL
                   AND received_at > ?3",
                params![id, owner, now - DROP_KEPT_SECONDS],
                |row| row.get(0),
            )
            .optional()
    }

    pub(crate) fn close_request(&self, id: &str, owner: &str, now: i64) -> rusqlite::Result<bool> {
        let closed = self.conn().execute(
            "UPDATE requests SET ciphertext = NULL, destroyed_at = ?3
             WHERE id = ?1 AND owner = ?2 AND destroyed_at IS NULL",
            params![id, owner, now],
        )?;
        Ok(closed == 1)
    }

    pub(crate) fn close_session(&self, verifier: &str) -> rusqlite::Result<()> {
        self.conn().execute(
            "DELETE FROM sessions WHERE verifier = ?1",
            params![verifier],
        )?;
        Ok(())
    }
}

fn journal(
    conn: &Connection,
    id: &str,
    now: i64,
    expires_at: i64,
    entry: &Entry,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO shares (id, owner, email, label, language, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            entry.owner,
            entry.email,
            entry.label,
            entry.language.code(),
            now,
            expires_at
        ],
    )?;
    Ok(())
}

fn insert_secret(
    conn: &Connection,
    id: &str,
    ciphertext: &[u8],
    expires_at: i64,
    verifier: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO secrets (id, ciphertext, expires_at, verifier) VALUES (?1, ?2, ?3, ?4)",
        params![id, ciphertext, expires_at, verifier],
    )?;
    Ok(())
}

fn anonymous_stored(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT (SELECT COALESCE(SUM(size), 0) FROM files
                 WHERE NOT EXISTS (SELECT 1 FROM shares WHERE shares.id = files.id))
              + (SELECT COALESCE(SUM(length(ciphertext)), 0) FROM secrets
                 WHERE NOT EXISTS (SELECT 1 FROM shares WHERE shares.id = secrets.id))",
        [],
        |row| row.get(0),
    )
}

fn record_outcome(
    conn: &Connection,
    id: &str,
    outcome: &str,
    now: i64,
) -> rusqlite::Result<Option<Notice>> {
    let notice = conn
        .query_row(
            &format!(
                "UPDATE shares SET outcome = ?2, outcome_at = ?3 WHERE id = ?1
                 RETURNING {NOTICE_COLUMNS}"
            ),
            params![id, outcome, now],
            notice,
        )
        .optional()?;
    Ok(notice.flatten())
}

fn notice(row: &Row) -> rusqlite::Result<Option<Notice>> {
    let Some(email) = row.get(0)? else {
        return Ok(None);
    };
    let language: String = row.get(2)?;
    Ok(Some(Notice {
        email,
        name: row.get(1)?,
        language: language.parse().map_err(|e: String| {
            rusqlite::Error::FromSqlConversionFailure(2, Type::Text, e.into())
        })?,
        created_at: row.get(3)?,
        at: row.get(4)?,
    }))
}
