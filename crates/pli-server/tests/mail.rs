#[path = "support/smtp.rs"]
mod smtp;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use pli_server::{Anonymous, Entry, Language, Mailer, ShareStatus, Site, Store, app, now, purge};
use smtp::Inbox;
use tempfile::TempDir;
use tower::ServiceExt;

const AGE_FILE: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nCIPHERTEXT-MARKER-51b0e2";
const SENDER: &str = "pli@vault.example";
const CREATED_AT: i64 = 1_700_000_000;
const CREATED_AT_UTC: &str = "2023-11-14 22:13 UTC";
const ONE_HOUR: i64 = 3_600;
const MAX_FAILURES: usize = 5;
const VERIFIER: &str = "82ceb16139531c80b98014e8107c88f2e42c386c8899f20ee9475b8c4994bd39";
const WRONG_TOKEN: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const ALICE: Entry = Entry {
    owner: "alice",
    email: Some("alice@inrage.example"),
    label: Some("Accès FTP, AVL-27"),
    language: Language::Fr,
};

struct Team {
    _dir: TempDir,
    store: Store,
    app: Router,
}

impl Team {
    fn start(smtp_url: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let mailer = Mailer::new(smtp_url, SENDER).unwrap();
        let app = app(
            store.clone(),
            dir.path(),
            Site::default(),
            None,
            Some(mailer),
            Anonymous::default(),
            Default::default(),
            None,
        );
        Team {
            _dir: dir,
            store,
            app,
        }
    }

    fn share(&self, id: &str, created_at: i64, expires_at: i64) {
        self.store
            .insert(id, AGE_FILE, created_at, expires_at, None, Some(&ALICE))
            .unwrap();
    }

    async fn reveal(&self, id: &str) -> StatusCode {
        self.reveal_with(id, "").await
    }

    async fn reveal_with(&self, id: &str, token: &str) -> StatusCode {
        let request = Request::post(format!("/api/secrets/{id}/reveal"))
            .body(Body::from(token.to_string()))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap().status()
    }
}

#[tokio::test]
async fn reading_a_share_mails_its_creator_the_label_and_dates_without_content_or_link() {
    let inbox = Inbox::start().await;
    let team = Team::start(&inbox.url);
    team.share("a1", CREATED_AT, now() + ONE_HOUR);

    let status = team.reveal("a1").await;
    let mail = inbox.next().await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(mail.to, "alice@inrage.example");
    assert!(mail.data.contains("« Accès FTP, AVL-27 »"));
    assert!(mail.data.contains(CREATED_AT_UTC));
    assert!(
        mail.data
            .contains(&chrono::Utc::now().format("%Y-%m-%d").to_string())
    );
    assert!(mail.data.contains("a été lu"));
    assert!(!mail.data.contains("CIPHERTEXT-MARKER"));
    assert!(!mail.data.contains("/s/"));
}

#[tokio::test]
async fn a_failing_mail_relay_does_not_prevent_reading() {
    let team = Team::start(&smtp::unreachable_url().await);
    team.share("a1", now(), now() + ONE_HOUR);

    assert_eq!(team.reveal("a1").await, StatusCode::OK);
}

#[tokio::test]
async fn the_purge_mails_the_creator_of_a_share_that_expired_unread() {
    let inbox = Inbox::start().await;
    let team = Team::start(&inbox.url);
    let deadline = now() + ONE_HOUR;
    team.share("a1", deadline - ONE_HOUR, deadline);
    let mailer = Mailer::new(&inbox.url, SENDER).unwrap();

    let purged = purge(&team.store, Some(&mailer), &Default::default(), deadline)
        .await
        .unwrap();
    let mail = inbox.next().await;

    assert_eq!(purged, 1);
    assert_eq!(mail.to, "alice@inrage.example");
    assert!(mail.data.contains("« Accès FTP, AVL-27 »"));
    assert!(mail.data.contains("a expiré"));
    assert!(mail.data.contains("sans avoir été lu"));
    assert_eq!(
        team.store.shares("alice", deadline).unwrap()[0].status,
        ShareStatus::Expired
    );
}

#[tokio::test]
async fn a_failing_mail_relay_does_not_prevent_the_purge() {
    let unreachable = smtp::unreachable_url().await;
    let team = Team::start(&unreachable);
    let deadline = now() + ONE_HOUR;
    team.share("a1", deadline - ONE_HOUR, deadline);
    let mailer = Mailer::new(&unreachable, SENDER).unwrap();

    let purged = purge(&team.store, Some(&mailer), &Default::default(), deadline)
        .await
        .unwrap();

    assert_eq!(purged, 1);
    assert_eq!(team.reveal("a1").await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_purge_forgets_journal_entries_older_than_ninety_days() {
    let team = Team::start(&smtp::unreachable_url().await);
    let day = 86_400;
    team.share("old", now() - 91 * day, now() - 91 * day + ONE_HOUR);
    team.share("recent", now() - 89 * day, now() - 89 * day + ONE_HOUR);

    purge(&team.store, None, &Default::default(), now())
        .await
        .unwrap();

    let journal = team.store.shares("alice", now()).unwrap();
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].id, "recent");
}

#[tokio::test]
async fn destroying_a_share_after_too_many_wrong_passphrases_mails_its_creator() {
    let inbox = Inbox::start().await;
    let team = Team::start(&inbox.url);
    team.store
        .insert(
            "a1",
            AGE_FILE,
            CREATED_AT,
            now() + ONE_HOUR,
            Some(VERIFIER),
            Some(&ALICE),
        )
        .unwrap();

    let mut statuses = Vec::new();
    for _ in 0..MAX_FAILURES {
        statuses.push(team.reveal_with("a1", WRONG_TOKEN).await);
    }
    let mail = inbox.next().await;

    assert_eq!(statuses.last(), Some(&StatusCode::GONE));
    assert_eq!(mail.to, "alice@inrage.example");
    assert!(mail.data.contains("« Accès FTP, AVL-27 »"));
    assert!(mail.data.contains("phrases de passe fausses"));
    assert!(mail.data.contains(CREATED_AT_UTC));
    assert!(!mail.data.contains("CIPHERTEXT-MARKER"));
}
