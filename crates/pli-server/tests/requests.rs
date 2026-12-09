#[path = "support/provider.rs"]
mod provider;
#[path = "support/smtp.rs"]
mod smtp;
#[path = "support/team.rs"]
mod team;

use axum::http::{Method, StatusCode};
use pli_server::{Anonymous, Mailer, Metrics, now, purge};
use provider::{ALICE, Account, BOB};
use smtp::Inbox;
use team::{Reply, TeamServer};

const DROP: &[u8] = b"age-encryption.org/v1\n-> stanza\n--- mac\nDROP-MARKER-0c4e1a";
const MARKER: &[u8] = b"DROP-MARKER-0c4e1a";
const SEVEN_DAYS: i64 = 7 * 86_400;
const A_MINUTE: i64 = 60;

async fn member_with_key(server: &TeamServer, account: Account) -> String {
    let session = server.session(account).await;
    let key = pli_crypto::generate_identity();
    server.put_key(("cookie", &session), "", &key.public).await;
    session
}

async fn request(server: &TeamServer, credentials: (&str, &str), query: &str) -> Reply {
    server
        .send(
            Method::POST,
            &format!("/api/requests?{query}"),
            &[credentials, ("sec-fetch-site", "same-origin")],
            b"",
        )
        .await
}

async fn fill(server: &TeamServer, id: &str, body: &[u8]) -> StatusCode {
    server
        .send(Method::POST, &format!("/api/requests/{id}/drop"), &[], body)
        .await
        .status
}

async fn read(server: &TeamServer, credentials: (&str, &str), id: &str) -> Reply {
    server
        .send(
            Method::GET,
            &format!("/api/requests/{id}/drop"),
            &[credentials],
            b"",
        )
        .await
}

#[tokio::test]
async fn a_request_takes_one_drop_that_its_member_reads_back() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let created = request(&server, ("cookie", &bob), "expires=1w&label=FTP").await;

    let first = fill(&server, &created.body, DROP).await;
    let second = fill(&server, &created.body, DROP).await;
    let drop = read(&server, ("cookie", &bob), &created.body).await;

    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(first, StatusCode::NO_CONTENT);
    assert_eq!(second, StatusCode::NOT_FOUND);
    assert_eq!(drop.status, StatusCode::OK);
    assert_eq!(drop.body.as_bytes(), DROP);
}

#[tokio::test]
async fn an_anonymous_visitor_cannot_create_a_request() {
    let server = TeamServer::start().await;

    let created = request(&server, ("x-nobody", "1"), "expires=1w&label=FTP").await;

    assert_eq!(created.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_member_creates_requests_only_once_they_have_a_key() {
    let server = TeamServer::start().await;
    let bob = server.session(BOB).await;

    let created = request(&server, ("cookie", &bob), "expires=1w&label=FTP").await;

    assert_eq!(created.status, StatusCode::CONFLICT);
}

async fn filled_request(server: &TeamServer, session: &str) -> String {
    let id = request(server, ("cookie", session), "expires=1d&label=FTP")
        .await
        .body;
    assert_eq!(fill(server, &id, DROP).await, StatusCode::NO_CONTENT);
    id
}

fn database_holds_the_drop(server: &TeamServer) -> bool {
    let bytes = std::fs::read(server._dir.path().join("pli.db")).unwrap();
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

#[tokio::test]
async fn only_the_member_who_asked_reads_the_drop() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let alice = member_with_key(&server, ALICE).await;
    let id = filled_request(&server, &bob).await;

    let by_alice = read(&server, ("cookie", &alice), &id).await;
    let by_nobody = read(&server, ("x-nobody", "1"), &id).await;

    assert_eq!(by_alice.status, StatusCode::NOT_FOUND);
    assert_eq!(by_nobody.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_drop_stays_readable_for_seven_days_then_the_purge_erases_it() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let id = filled_request(&server, &bob).await;
    let metrics = Metrics::default();
    let token = format!("Bearer {}", server.provider.access_token(BOB));
    let bearer = ("authorization", token.as_str());

    purge(&server.store, None, &metrics, now() + SEVEN_DAYS - A_MINUTE)
        .await
        .unwrap();
    let before = read(&server, bearer, &id).await;
    let again = read(&server, bearer, &id).await;
    purge(&server.store, None, &metrics, now() + SEVEN_DAYS + A_MINUTE)
        .await
        .unwrap();
    let after = read(&server, bearer, &id).await;

    assert_eq!(before.status, StatusCode::OK);
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(after.status, StatusCode::NOT_FOUND);
    assert!(!database_holds_the_drop(&server));
}

async fn delete(server: &TeamServer, session: &str, id: &str) -> StatusCode {
    server
        .send(
            Method::DELETE,
            &format!("/api/requests/{id}"),
            &[("cookie", session), ("sec-fetch-site", "same-origin")],
            b"",
        )
        .await
        .status
}

#[tokio::test]
async fn the_member_deletes_a_drop_before_its_seven_days() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let alice = member_with_key(&server, ALICE).await;
    let id = filled_request(&server, &bob).await;

    let by_alice = delete(&server, &alice, &id).await;
    let by_bob = delete(&server, &bob, &id).await;
    let after = read(&server, ("cookie", &bob), &id).await;

    assert_eq!(by_alice, StatusCode::NOT_FOUND);
    assert_eq!(by_bob, StatusCode::NO_CONTENT);
    assert_eq!(after.status, StatusCode::NOT_FOUND);
    assert!(!database_holds_the_drop(&server));
}

#[tokio::test]
async fn a_deleted_request_no_longer_takes_a_drop() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let id = request(&server, ("cookie", &bob), "expires=1d&label=FTP")
        .await
        .body;

    let deleted = delete(&server, &bob, &id).await;
    let filled = fill(&server, &id, DROP).await;

    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert_eq!(filled, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_drop_mails_the_member_who_asked_without_its_content() {
    let inbox = Inbox::start().await;
    let mailer = Mailer::new(&inbox.url, "pli@vault.example").unwrap();
    let server = TeamServer::start_with(Some(mailer), Anonymous::default()).await;
    let bob = member_with_key(&server, BOB).await;
    let id = request(
        &server,
        ("cookie", &bob),
        "expires=1d&label=Acc%C3%A8s%20FTP",
    )
    .await
    .body;

    fill(&server, &id, DROP).await;
    let mail = inbox.next().await;

    assert_eq!(mail.to, "bob@inrage.example");
    assert!(mail.data.contains("« Accès FTP »"));
    assert!(mail.data.contains("dépôt"));
    assert!(!mail.data.contains("DROP-MARKER"));
    assert!(!mail.data.contains(&id));
}

#[tokio::test]
async fn the_drop_page_encrypts_for_the_member_and_the_rescue_key_until_the_drop() {
    let server = TeamServer::start().await;
    let bob = server.session(BOB).await;
    let key = pli_crypto::generate_identity();
    server.put_key(("cookie", &bob), "", &key.public).await;
    let id = request(
        &server,
        ("cookie", &bob),
        "expires=1d&label=Acc%C3%A8s%20FTP",
    )
    .await
    .body;

    let open = server
        .send(Method::GET, &format!("/d/{id}"), &[], b"")
        .await;
    fill(&server, &id, DROP).await;
    let closed = server
        .send(Method::GET, &format!("/d/{id}"), &[], b"")
        .await;

    assert_eq!(open.status, StatusCode::OK);
    assert!(open.body.contains(&key.public));
    assert!(open.body.contains(&server.rescue.public));
    assert!(open.body.contains("Accès FTP"));
    assert_eq!(closed.status, StatusCode::OK);
    assert!(!closed.body.contains(&key.public));
    assert!(!closed.body.contains("Accès FTP"));
}

#[tokio::test]
async fn the_requests_page_lists_the_member_requests_and_what_became_of_them() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let alice = member_with_key(&server, ALICE).await;
    let waiting = request(&server, ("cookie", &bob), "expires=1w&label=Base%20MySQL")
        .await
        .body;
    let received = request(
        &server,
        ("cookie", &bob),
        "expires=1w&label=Acc%C3%A8s%20FTP",
    )
    .await
    .body;
    request(
        &server,
        ("cookie", &alice),
        "expires=1w&label=Cl%C3%A9%20SSH",
    )
    .await;
    fill(&server, &received, DROP).await;

    let page = server
        .send(Method::GET, "/requests", &[("cookie", &bob)], b"")
        .await;
    let anonymous = server.send(Method::GET, "/requests", &[], b"").await;

    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Base MySQL"));
    assert!(page.body.contains(&format!("/d/{waiting}")));
    assert!(page.body.contains("Accès FTP"));
    assert!(page.body.contains(&format!("data-read=\"{received}\"")));
    assert!(!page.body.contains(&format!("data-read=\"{waiting}\"")));
    assert!(!page.body.contains("Clé SSH"));
    assert_eq!(anonymous.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_request_needs_a_label() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;

    let unlabelled = request(&server, ("cookie", &bob), "expires=1w").await;
    let blank = request(&server, ("cookie", &bob), "expires=1w&label=%20%20").await;

    assert_eq!(unlabelled.status, StatusCode::BAD_REQUEST);
    assert_eq!(blank.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_metrics_count_drops_without_naming_any() {
    let server = TeamServer::start().await;
    let bob = member_with_key(&server, BOB).await;
    let id = filled_request(&server, &bob).await;

    let scraped = server.scrape().await;

    assert!(scraped.body.contains("pli_drops_received_total 1"));
    assert!(!scraped.body.contains(&id));
}
