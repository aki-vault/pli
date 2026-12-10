use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use pli_server::{Anonymous, Language, Site, Store, app};
use tempfile::TempDir;
use tower::ServiceExt;

const AGE_FILE: &[u8] =
    b"age-encryption.org/v1\n-> mlkem768x25519 stanza\n--- mac\nCIPHERTEXT-MARKER-7f3a9c";
const MARKER: &[u8] = b"CIPHERTEXT-MARKER-7f3a9c";
const ONE_HOUR_LATER: i64 = 3_601;
const TOKEN: &[u8] = b"7c12ab1264a1baa7cb6bea49180877a6b52b4dc94d352f378349e8bc21731868";
const WRONG_TOKEN: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000";
const ANONYMOUS_PER_HOUR: usize = 20;
const VERIFIER: &str = "82ceb16139531c80b98014e8107c88f2e42c386c8899f20ee9475b8c4994bd39";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

struct Server {
    dir: TempDir,
    store: Store,
    app: Router,
}

impl Server {
    fn start() -> Self {
        Self::start_in(Language::Fr)
    }

    fn start_in(default_language: Language) -> Self {
        Self::start_with(default_language, Anonymous::default())
    }

    fn start_with(default_language: Language, anonymous: Anonymous) -> Self {
        let site = Site {
            default_language,
            ..Site::default()
        };
        Self::start_on(site, anonymous)
    }

    fn start_on(site: Site, anonymous: Anonymous) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let app = app(
            store.clone(),
            dir.path(),
            site,
            None,
            None,
            anonymous,
            Default::default(),
            None,
        );
        Server { dir, store, app }
    }

    fn database_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir.path().join("pli.db")).unwrap()
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from(body.to_vec()))
            .unwrap();
        self.send_request(request).await
    }

    async fn send_request(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    async fn page(&self, uri: &str, headers: &[(&str, &str)]) -> String {
        let request = headers
            .iter()
            .fold(Request::builder().uri(uri), |request, (name, value)| {
                request.header(*name, *value)
            })
            .body(Body::empty())
            .unwrap();
        let (status, _, page) = self.send_request(request).await;
        assert_eq!(status, StatusCode::OK);
        String::from_utf8(page).unwrap()
    }

    async fn create(&self, expires: &str, body: &[u8]) -> String {
        let (status, _, id) = self
            .send(
                Method::POST,
                &format!("/api/secrets?expires={expires}"),
                body,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        String::from_utf8(id).unwrap()
    }

    async fn create_protected(&self, verifier: &str) -> (StatusCode, String) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/secrets?expires=1h")
            .header("pli-verifier", verifier)
            .body(Body::from(AGE_FILE))
            .unwrap();
        let (status, _, id) = self.send_request(request).await;
        (status, String::from_utf8(id).unwrap())
    }

    fn behind_proxy() -> Self {
        Self::start_with(
            Language::Fr,
            Anonymous {
                client_ip_header: Some("x-forwarded-for".to_string()),
                ..Anonymous::default()
            },
        )
    }

    async fn create_from(&self, forwarded_for: &str) -> StatusCode {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/secrets?expires=1h")
            .header("x-forwarded-for", forwarded_for)
            .body(Body::from(AGE_FILE))
            .unwrap();
        self.send_request(request).await.0
    }

    async fn reveal(&self, id: &str) -> (StatusCode, Vec<u8>) {
        self.reveal_with(id, b"").await
    }

    async fn reveal_with(&self, id: &str, token: &[u8]) -> (StatusCode, Vec<u8>) {
        let (status, _, body) = self
            .send(Method::POST, &format!("/api/secrets/{id}/reveal"), token)
            .await;
        (status, body)
    }
}

#[tokio::test]
async fn a_created_secret_is_revealed_with_its_exact_ciphertext() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    let (status, body) = server.reveal(&id).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, AGE_FILE);
}

#[tokio::test]
async fn a_secret_cannot_be_revealed_twice() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;
    server.reveal(&id).await;

    let (status, body) = server.reveal(&id).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_empty());
}

#[tokio::test]
async fn the_server_refuses_anything_that_is_not_an_age_file() {
    let server = Server::start();

    let (status, _, _) = server
        .send(
            Method::POST,
            "/api/secrets?expires=1h",
            b"mot de passe en clair",
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_one_hour_and_one_day_expirations_are_accepted() {
    let server = Server::start();

    let (status, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1w", AGE_FILE)
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.create("1d", AGE_FILE).await;
}

#[tokio::test]
async fn secret_ids_carry_at_least_128_random_bits() {
    let server = Server::start();

    let first = server.create("1h", AGE_FILE).await;
    let second = server.create("1h", AGE_FILE).await;

    assert_eq!(first.len(), 32);
    assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(first, second);
}

#[tokio::test]
async fn the_public_port_does_not_serve_the_metrics() {
    let server = Server::start();

    let (status, _, _) = server.send(Method::GET, "/metrics", b"").await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_purge_physically_erases_expired_secrets() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;
    assert!(contains(&server.database_bytes(), MARKER));

    let purged = pli_server::purge(
        &server.store,
        None,
        &Default::default(),
        pli_server::now() + ONE_HOUR_LATER,
    )
    .await
    .unwrap();

    assert_eq!(purged, 1);
    assert_eq!(server.reveal(&id).await.0, StatusCode::NOT_FOUND);
    assert!(!contains(&server.database_bytes(), MARKER));
}

#[tokio::test]
async fn the_purge_keeps_secrets_that_have_not_expired() {
    let server = Server::start();
    let id = server.create("1d", AGE_FILE).await;

    pli_server::purge(
        &server.store,
        None,
        &Default::default(),
        pli_server::now() + ONE_HOUR_LATER,
    )
    .await
    .unwrap();

    assert_eq!(server.reveal(&id).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_anonymous_text_gives_its_stored_space_back_once_purged() {
    let one_text = Anonymous {
        stored_bytes: AGE_FILE.len(),
        ..Anonymous::default()
    };
    let server = Server::start_with(Language::Fr, one_text);
    server.create("1h", AGE_FILE).await;

    let (full, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1h", AGE_FILE)
        .await;
    pli_server::purge(
        &server.store,
        None,
        &Default::default(),
        pli_server::now() + ONE_HOUR_LATER,
    )
    .await
    .unwrap();
    let (freed, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1h", AGE_FILE)
        .await;

    assert_eq!(full, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(freed, StatusCode::CREATED);
}

#[tokio::test]
async fn opening_the_link_shows_a_button_without_consuming_the_secret() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    let (status, _, page) = server.send(Method::GET, &format!("/s/{id}"), b"").await;

    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8(page)
            .unwrap()
            .contains("Afficher le secret")
    );
    assert_eq!(
        server.reveal(&id).await,
        (StatusCode::OK, AGE_FILE.to_vec())
    );
}

#[tokio::test]
async fn the_home_page_offers_the_text_form() {
    let server = Server::start();

    let (status, _, page) = server.send(Method::GET, "/", b"").await;

    let page = String::from_utf8(page).unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("<textarea"));
    assert!(page.contains("value=\"1h\"") && page.contains("value=\"1d\""));
}

#[tokio::test]
async fn pages_and_api_send_strict_privacy_headers() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    for (method, uri) in [
        (Method::GET, "/".to_string()),
        (Method::GET, format!("/s/{id}")),
        (Method::POST, format!("/api/secrets/{id}/reveal")),
    ] {
        let (_, headers, _) = server.send(method, &uri, b"").await;
        let csp = headers["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'none'"), "{uri}: {csp}");
        assert!(
            !csp.contains("http"),
            "{uri}: no third-party origin allowed"
        );
        assert_eq!(headers["referrer-policy"], "no-referrer", "{uri}");
        assert_eq!(headers["cache-control"], "no-store", "{uri}");
        assert_eq!(headers["x-content-type-options"], "nosniff", "{uri}");
    }
}

#[tokio::test]
async fn every_response_isolates_the_window_and_denies_device_features() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    for (method, uri) in [
        (Method::GET, "/".to_string()),
        (Method::POST, format!("/api/secrets/{id}/reveal")),
        (Method::GET, "/assets/pli.db".to_string()),
        (Method::GET, "/nowhere".to_string()),
    ] {
        let (_, headers, _) = server.send(method, &uri, b"").await;
        assert_eq!(
            headers["cross-origin-opener-policy"], "same-origin",
            "{uri}"
        );
        let policy = headers["permissions-policy"].to_str().unwrap();
        for feature in ["camera=()", "microphone=()", "geolocation=()"] {
            assert!(policy.contains(feature), "{uri}: {policy}");
        }
    }
}

#[tokio::test]
async fn a_protected_secret_survives_a_wrong_or_missing_token_and_opens_with_the_right_one() {
    let server = Server::start();
    let (_, id) = server.create_protected(VERIFIER).await;

    assert_eq!(
        server.reveal_with(&id, WRONG_TOKEN).await,
        (StatusCode::FORBIDDEN, Vec::new())
    );
    assert_eq!(server.reveal(&id).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        server.reveal_with(&id, TOKEN).await,
        (StatusCode::OK, AGE_FILE.to_vec())
    );
    assert_eq!(
        server.reveal_with(&id, TOKEN).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn five_wrong_tokens_destroy_a_protected_secret() {
    let server = Server::start();
    let (_, id) = server.create_protected(VERIFIER).await;
    for _ in 0..4 {
        assert_eq!(
            server.reveal_with(&id, WRONG_TOKEN).await.0,
            StatusCode::FORBIDDEN
        );
    }

    assert_eq!(
        server.reveal_with(&id, WRONG_TOKEN).await.0,
        StatusCode::GONE
    );
    assert_eq!(
        server.reveal_with(&id, TOKEN).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(!contains(&server.database_bytes(), MARKER));
}

#[tokio::test]
async fn the_verifier_must_be_a_sha256_in_hex() {
    let server = Server::start();

    for verifier in [
        "",
        "82ceb161",
        &VERIFIER.replace('f', "g"),
        &VERIFIER.to_uppercase(),
    ] {
        assert_eq!(
            server.create_protected(verifier).await.0,
            StatusCode::BAD_REQUEST,
            "{verifier}"
        );
    }
}

#[tokio::test]
async fn a_secret_without_passphrase_ignores_a_token() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    assert_eq!(
        server.reveal_with(&id, TOKEN).await,
        (StatusCode::OK, AGE_FILE.to_vec())
    );
}

#[tokio::test]
async fn a_malformed_token_is_rejected_without_counting_as_a_failure() {
    let server = Server::start();
    let (_, id) = server.create_protected(VERIFIER).await;

    for _ in 0..5 {
        assert_eq!(
            server.reveal_with(&id, b"pas un jeton").await.0,
            StatusCode::BAD_REQUEST
        );
    }

    assert_eq!(server.reveal_with(&id, TOKEN).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_interface_follows_the_language_preferred_by_the_browser() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;
    let secret_page = format!("/s/{id}");

    let english = server
        .page(&secret_page, &[("accept-language", "fr;q=0.5, en-GB")])
        .await;
    let french = server
        .page(
            &secret_page,
            &[("accept-language", "fr-FR,fr;q=0.9,en;q=0.8")],
        )
        .await;

    assert!(english.contains(r#"<html lang="en">"#));
    assert!(english.contains("Show the secret"));
    assert!(french.contains(r#"<html lang="fr">"#));
    assert!(french.contains("Afficher le secret"));
}

#[tokio::test]
async fn the_language_picked_in_the_selector_wins_over_the_browser() {
    let server = Server::start();

    let page = server
        .page(
            "/",
            &[("accept-language", "fr"), ("cookie", "theme=dark; lang=en")],
        )
        .await;

    assert!(page.contains(r#"<html lang="en">"#));
    assert!(page.contains("Generate a password"));
}

#[tokio::test]
async fn a_browser_language_pli_does_not_speak_gets_the_configured_default() {
    let english_instance = Server::start_in(Language::En);
    let french_instance = Server::start_in(Language::Fr);

    let english = english_instance
        .page("/", &[("accept-language", "de-DE,de;q=0.9")])
        .await;
    let french = french_instance.page("/", &[]).await;

    assert!(english.contains(r#"<html lang="en">"#));
    assert!(french.contains(r#"<html lang="fr">"#));
}

#[tokio::test]
async fn a_quality_outside_zero_to_one_is_ignored() {
    let server = Server::start();

    let page = server
        .page("/", &[("accept-language", "fr;q=5, en;q=0.9")])
        .await;

    assert!(page.contains(r#"<html lang="en">"#));
}

#[tokio::test]
async fn an_anonymous_text_is_limited_to_ten_kilobytes() {
    let server = Server::start();
    let identity = pli_crypto::generate_identity();
    let ten_kilobytes =
        pli_crypto::encrypt_with_passphrase(&identity.public, "phrase", &[b'a'; 10_240]).unwrap();
    let eleven_kilobytes = pli_crypto::encrypt(&identity.public, &[b'a'; 11_264]).unwrap();

    server.create("1h", &ten_kilobytes).await;
    let (status, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1h", &eleven_kilobytes)
        .await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn an_address_may_send_twenty_anonymous_shares_per_hour() {
    let server = Server::behind_proxy();
    for _ in 0..ANONYMOUS_PER_HOUR {
        assert_eq!(server.create_from("203.0.113.7").await, StatusCode::CREATED);
    }

    assert_eq!(
        server.create_from("203.0.113.7").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        server.create_from("198.51.100.1").await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn the_address_is_the_one_the_trusted_proxy_appended() {
    let server = Server::behind_proxy();
    for i in 0..ANONYMOUS_PER_HOUR {
        let forged = format!("192.0.2.{i}, 203.0.113.7");
        assert_eq!(server.create_from(&forged).await, StatusCode::CREATED);
    }

    assert_eq!(
        server.create_from("192.0.2.99, 203.0.113.7").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn closing_anonymous_creation_refuses_anonymous_shares_and_says_so() {
    let closed = Anonymous {
        enabled: false,
        ..Anonymous::default()
    };
    let server = Server::start_with(Language::Fr, closed);

    let (status, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1h", AGE_FILE)
        .await;
    let home = server.page("/", &[]).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!home.contains(r#"id="share""#));
    assert!(home.contains("Les envois anonymes sont fermés"));
}

#[tokio::test]
async fn the_page_of_an_anonymous_share_says_it_was_sent_anonymously() {
    let server = Server::start();
    let id = server.create("1h", AGE_FILE).await;

    let page = server.page(&format!("/s/{id}"), &[]).await;

    assert!(page.contains("envoyé anonymement"));
}

#[tokio::test]
async fn every_page_gives_the_configured_abuse_address() {
    let reporting = Anonymous {
        abuse_contact: Some("abus@vault.example".to_string()),
        ..Anonymous::default()
    };
    let server = Server::start_with(Language::Fr, reporting);

    let home = server.page("/", &[]).await;
    let secret = server.page("/s/0123", &[]).await;

    assert!(home.contains(r#"href="mailto:abus@vault.example""#));
    assert!(secret.contains(r#"href="mailto:abus@vault.example""#));
}

#[tokio::test]
async fn an_ipv6_client_shares_one_quota_across_its_slash_64() {
    let server = Server::behind_proxy();
    for i in 0..ANONYMOUS_PER_HOUR {
        let address = format!("2001:db8:1:2::{i:x}");
        assert_eq!(server.create_from(&address).await, StatusCode::CREATED);
    }

    assert_eq!(
        server.create_from("2001:db8:1:2:abcd::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn every_page_carries_the_configured_name() {
    let site = Site {
        name: "Coffre <Acme>".to_string(),
        ..Site::default()
    };
    let server = Server::start_on(site, Anonymous::default());

    let home = server.page("/", &[]).await;
    let secret = server.page("/s/0123", &[]).await;

    for page in [home, secret] {
        assert!(page.contains("<title>Coffre &#60;Acme&#62;</title>"));
        assert!(page.contains(r#"<a href="/">Coffre &#60;Acme&#62;</a>"#));
        assert!(!page.contains(">Pli<"));
    }
}

#[tokio::test]
async fn the_hourly_anonymous_quota_follows_the_configuration() {
    let strict = Anonymous {
        per_hour: 2,
        ..Anonymous::default()
    };
    let server = Server::start_with(Language::Fr, strict);

    let statuses = [
        server.create_from("203.0.113.7").await,
        server.create_from("203.0.113.7").await,
        server.create_from("203.0.113.7").await,
    ];

    assert_eq!(
        statuses,
        [
            StatusCode::CREATED,
            StatusCode::CREATED,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
}

#[tokio::test]
async fn the_anonymous_text_size_follows_the_configuration() {
    let strict = Anonymous {
        text_bytes: 1_024,
        ..Anonymous::default()
    };
    let server = Server::start_with(Language::Fr, strict);
    let identity = pli_crypto::generate_identity();
    let two_kilobytes = pli_crypto::encrypt(&identity.public, &[b'a'; 2_048]).unwrap();

    let (status, _, _) = server
        .send(Method::POST, "/api/secrets?expires=1h", &two_kilobytes)
        .await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn assets_are_checked_again_so_a_new_release_never_mixes_with_a_cached_one() {
    let server = Server::start();
    std::fs::write(server.dir.path().join("app.js"), "export {};").unwrap();

    let (status, headers, _) = server.send(Method::GET, "/assets/app.js", b"").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-cache");
}
