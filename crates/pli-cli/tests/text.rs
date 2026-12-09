#[path = "support/serve.rs"]
mod serve;

use pli_cli::{Expiry, Link, Received};
use pli_server::{Anonymous, Site, Store, app};
use serve::serve;
use tempfile::TempDir;

struct Server {
    _dir: TempDir,
    url: String,
}

impl Server {
    fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("pli.db")).unwrap();
        let routes = app(
            store,
            dir.path(),
            Site::default(),
            None,
            None,
            Anonymous::default(),
            Default::default(),
            None,
        );
        let url = serve(|_| routes);
        Server { _dir: dir, url }
    }
}

fn read(link: &str, passphrase: Option<&str>) -> Result<Vec<u8>, pli_cli::Error> {
    let mut plaintext = Vec::new();
    let received = pli_cli::get(&Link::parse(link)?, passphrase, &mut plaintext)?;
    assert!(matches!(received, Received::Text));
    Ok(plaintext)
}

#[test]
fn a_sent_text_reads_back_once_through_a_browser_shaped_link() {
    let server = Server::start();

    let link = pli_cli::send(&server.url, b"hunter2\n", Expiry::Hour, None).unwrap();

    let key = link.strip_prefix(&format!("{}/s/", server.url)).unwrap();
    assert!(
        key.split_once('#')
            .unwrap()
            .1
            .starts_with("AGE-SECRET-KEY-PQ-1")
    );
    assert_eq!(read(&link, None).unwrap(), b"hunter2\n");
    assert!(matches!(read(&link, None), Err(pli_cli::Error::NotFound)));
}

#[test]
fn a_protected_text_needs_the_link_and_the_passphrase() {
    let server = Server::start();

    let link = pli_cli::send(&server.url, b"ftp: s3cret", Expiry::Day, Some("blue whale")).unwrap();

    assert!(Link::parse(&link).unwrap().protected);
    assert!(matches!(
        read(&link, Some("red whale")),
        Err(pli_cli::Error::WrongPassphrase)
    ));
    assert_eq!(read(&link, Some("blue whale")).unwrap(), b"ftp: s3cret");
}

#[test]
fn an_anonymous_text_over_the_server_limit_is_refused() {
    let server = Server::start();

    let sent = pli_cli::send(&server.url, &[b'x'; 64 * 1024], Expiry::Hour, None);

    assert!(matches!(sent, Err(pli_cli::Error::TooLarge)));
}

#[test]
fn a_link_with_a_cut_key_is_damaged() {
    let server = Server::start();
    let link = pli_cli::send(&server.url, b"hunter2", Expiry::Hour, None).unwrap();

    let parsed = Link::parse(&link[..link.len() - 3]);

    assert!(matches!(parsed, Err(pli_cli::Error::DamagedLink)));
}
