use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const START_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const ABUSE: (&str, &str) = ("PLI_ABUSE_CONTACT", "abus@vault.example");
const TEAM_ISSUER: (&str, &str) = ("PLI_OIDC_ISSUER", "https://id.example/");
const TEAM_CLIENT: (&str, &str) = ("PLI_OIDC_CLIENT_ID", "pli");
const TEAM_URL: (&str, &str) = ("PLI_PUBLIC_URL", "https://vault.example");
const TEAM_GROUP: (&str, &str) = ("PLI_OIDC_GROUP", "pli-equipe");

fn exit_status(server: &mut Child, still_running: &str) -> ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = server.try_wait().unwrap() {
            return status;
        }
        if started.elapsed() > START_TIMEOUT {
            server.kill().unwrap();
            panic!("{still_running}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn refused_start(vars: &[(&str, &str)]) -> String {
    let dir = TempDir::new().unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_pli-server"))
        .env_clear()
        .env("PLI_DATABASE", dir.path().join("pli.db"))
        .env("PLI_ADDRESS", "127.0.0.1:0")
        .envs(vars.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = exit_status(&mut server, &format!("the server started with {vars:?}"));
    assert!(!status.success());
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut server.stderr.take().unwrap(), &mut stderr).unwrap();
    stderr
}

#[test]
fn an_incomplete_configuration_stops_the_start_and_names_the_variable() {
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[], "PLI_ABUSE_CONTACT"),
        (&[("PLI_ABUSE_CONTACT", " ")], "PLI_ABUSE_CONTACT"),
        (
            &[
                ABUSE,
                ("PLI_OIDC_ISSUER", "https://id.example/"),
                ("PLI_OIDC_CLIENT_ID", ""),
            ],
            "PLI_OIDC_CLIENT_ID",
        ),
        (
            &[ABUSE, ("PLI_SMTP_URL", "smtp://relay:587")],
            "PLI_MAIL_FROM",
        ),
        (
            &[ABUSE, ("PLI_MAIL_FROM", "pli@vault.example")],
            "PLI_SMTP_URL",
        ),
        (&[ABUSE, ("PLI_OIDC_CLIENT_ID", "pli")], "PLI_OIDC_ISSUER"),
        (&[ABUSE, ("PLI_RESCUE_KEY", "age1pq1x")], "PLI_OIDC_ISSUER"),
        (
            &[ABUSE, TEAM_ISSUER, TEAM_CLIENT, TEAM_URL, TEAM_GROUP],
            "PLI_RESCUE_KEY",
        ),
        (
            &[
                ABUSE,
                TEAM_ISSUER,
                TEAM_CLIENT,
                TEAM_URL,
                TEAM_GROUP,
                ("PLI_RESCUE_KEY", "AGE-SECRET-KEY-PQ-1QQQQ"),
            ],
            "PLI_RESCUE_KEY",
        ),
        (&[ABUSE, ("PLI_OIDC_GROUP", "team")], "PLI_OIDC_ISSUER"),
        (
            &[ABUSE, ("PLI_OIDC_ISSUER", "https://id.example/")],
            "PLI_OIDC_CLIENT_ID",
        ),
        (
            &[ABUSE, ("PLI_ANONYMOUS_PER_HOUR", "many")],
            "PLI_ANONYMOUS_PER_HOUR",
        ),
        (
            &[ABUSE, ("PLI_DEFAULT_LANGUAGE", "de")],
            "PLI_DEFAULT_LANGUAGE",
        ),
    ];

    for (vars, missing) in cases {
        let stderr = refused_start(vars);

        assert!(stderr.contains(missing), "{vars:?} gave {stderr}");
    }
}

#[test]
fn a_terminate_signal_stops_the_server_cleanly() {
    let dir = TempDir::new().unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_pli-server"))
        .env_clear()
        .env("PLI_DATABASE", dir.path().join("pli.db"))
        .env("PLI_ADDRESS", "127.0.0.1:0")
        .env(ABUSE.0, ABUSE.1)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut banner = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(server.stdout.take().unwrap()),
        &mut banner,
    )
    .unwrap();
    assert!(banner.contains("listening"), "{banner}");

    let sent = Command::new("kill")
        .args(["-TERM", &server.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());

    let status = exit_status(&mut server, "the server ignored SIGTERM");
    assert!(status.success(), "{status}");
}
