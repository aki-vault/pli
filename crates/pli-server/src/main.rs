use axum::http::HeaderName;
use pli_server::{
    Anonymous, Language, Mailer, Metrics, Oidc, OidcConfig, Site, Storage, StorageConfig, Store,
    app, metrics_app, now, purge, purge_files, report, sentry_options,
};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

const PURGE_INTERVAL: Duration = Duration::from_secs(60);

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

fn setting(name: &str, default: &str) -> String {
    var(name).unwrap_or_else(|| default.to_string())
}

fn required(name: &str, lead: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("{name} is required when {lead} is set"))
}

fn only_with(lead: &str, followers: &[&str]) -> Result<(), String> {
    if var(lead).is_some() {
        return Ok(());
    }
    match followers.iter().find(|name| var(name).is_some()) {
        Some(follower) => Err(format!("{follower} is set but {lead} is missing")),
        None => Ok(()),
    }
}

fn site() -> Result<Site, String> {
    let defaults = Site::default();
    let default_language = match var("PLI_DEFAULT_LANGUAGE") {
        Some(code) => code
            .parse::<Language>()
            .map_err(|e| format!("PLI_DEFAULT_LANGUAGE: {e}"))?,
        None => defaults.default_language,
    };
    Ok(Site {
        name: var("PLI_NAME").unwrap_or(defaults.name),
        default_language,
        dump_warning: var("PLI_DUMP_WARNING"),
    })
}

fn rescue_key(lead: &str) -> Result<String, String> {
    let key = required("PLI_RESCUE_KEY", lead)?;
    if !pli_crypto::is_valid_recipient(&key) {
        return Err("PLI_RESCUE_KEY must be an age public key (age1pq1…)".to_string());
    }
    Ok(key.trim().to_string())
}

fn oidc_config() -> Result<Option<OidcConfig>, String> {
    const ISSUER: &str = "PLI_OIDC_ISSUER";
    only_with(
        ISSUER,
        &[
            "PLI_OIDC_CLIENT_ID",
            "PLI_OIDC_CLIENT_SECRET",
            "PLI_OIDC_GROUP",
            "PLI_OIDC_ADMIN_GROUP",
            "PLI_RESCUE_KEY",
        ],
    )?;
    let Some(issuer) = var(ISSUER) else {
        return Ok(None);
    };
    Ok(Some(OidcConfig {
        issuer,
        client_id: required("PLI_OIDC_CLIENT_ID", ISSUER)?,
        client_secret: var("PLI_OIDC_CLIENT_SECRET"),
        public_url: required("PLI_PUBLIC_URL", ISSUER)?,
        group: required("PLI_OIDC_GROUP", ISSUER)?,
        admin_group: var("PLI_OIDC_ADMIN_GROUP"),
        rescue_key: rescue_key(ISSUER)?,
    }))
}

fn mailer() -> Result<Option<Mailer>, Box<dyn std::error::Error>> {
    const SMTP_URL: &str = "PLI_SMTP_URL";
    only_with(SMTP_URL, &["PLI_MAIL_FROM"])?;
    let Some(url) = var(SMTP_URL) else {
        return Ok(None);
    };
    let from = required("PLI_MAIL_FROM", SMTP_URL)?;
    Ok(Some(Mailer::new(&url, &from)?))
}

fn storage() -> Result<Option<Storage>, String> {
    const ENDPOINT: &str = "PLI_S3_ENDPOINT";
    only_with(
        ENDPOINT,
        &[
            "PLI_S3_BUCKET",
            "PLI_S3_REGION",
            "PLI_S3_ACCESS_KEY",
            "PLI_S3_SECRET_KEY",
        ],
    )?;
    let Some(endpoint) = var(ENDPOINT) else {
        return Ok(None);
    };
    Storage::new(StorageConfig {
        endpoint,
        bucket: required("PLI_S3_BUCKET", ENDPOINT)?,
        region: required("PLI_S3_REGION", ENDPOINT)?,
        access_key: required("PLI_S3_ACCESS_KEY", ENDPOINT)?,
        secret_key: required("PLI_S3_SECRET_KEY", ENDPOINT)?,
    })
    .map(Some)
}

fn number(name: &str, default: usize) -> Result<usize, String> {
    match var(name) {
        Some(value) => value
            .parse()
            .map_err(|_| format!("{name} must be a whole number, not {value}")),
        None => Ok(default),
    }
}

fn anonymous() -> Result<Anonymous, String> {
    let defaults = Anonymous::default();
    let enabled = match setting("PLI_ANONYMOUS", "on").as_str() {
        "on" => true,
        "off" => false,
        other => return Err(format!("PLI_ANONYMOUS must be on or off, not {other}")),
    };
    let client_ip_header = var("PLI_CLIENT_IP_HEADER")
        .map(|name| {
            HeaderName::try_from(name.as_str())
                .map(|name| name.to_string())
                .map_err(|_| format!("PLI_CLIENT_IP_HEADER is not a header name: {name}"))
        })
        .transpose()?;
    let abuse_contact = var("PLI_ABUSE_CONTACT");
    if enabled && abuse_contact.is_none() {
        return Err("PLI_ABUSE_CONTACT is required while PLI_ANONYMOUS is on".to_string());
    }
    Ok(Anonymous {
        enabled,
        client_ip_header,
        abuse_contact,
        per_hour: number("PLI_ANONYMOUS_PER_HOUR", defaults.per_hour)?,
        text_bytes: number("PLI_ANONYMOUS_TEXT_BYTES", defaults.text_bytes)?,
        file_bytes: number("PLI_ANONYMOUS_FILE_BYTES", defaults.file_bytes)?,
        bytes_per_hour: number("PLI_ANONYMOUS_BYTES_PER_HOUR", defaults.bytes_per_hour)?,
        stored_bytes: number("PLI_ANONYMOUS_STORED_BYTES", defaults.stored_bytes)?,
    })
}

async fn purge_loop(
    store: Store,
    mailer: Option<Mailer>,
    metrics: Arc<Metrics>,
    storage: Option<Storage>,
) {
    let mut interval = tokio::time::interval(PURGE_INTERVAL);
    loop {
        interval.tick().await;
        if let Err(e) = purge(&store, mailer.as_ref(), &metrics, now()).await {
            report("purge failed", e);
        }
        if let Some(storage) = &storage
            && let Err(e) = purge_files(&store, storage, now()).await
        {
            report("file purge failed", e);
        }
    }
}

async fn serve_metrics(metrics: Arc<Metrics>) -> std::io::Result<()> {
    let Some(address) = var("PLI_METRICS_ADDRESS") else {
        return Ok(());
    };
    let listener = TcpListener::bind(&address).await?;
    println!("Pli metrics on http://{address}/metrics");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, metrics_app(metrics)).await {
            report("metrics listener stopped", e);
        }
    });
    Ok(())
}

async fn terminated() {
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            terminate.recv().await;
        }
        Err(e) => {
            report("cannot listen for SIGTERM", e);
            std::future::pending::<()>().await;
        }
    }
}

fn error_tracking() -> Result<Option<sentry::ClientInitGuard>, String> {
    let Some(dsn) = var("PLI_SENTRY_DSN") else {
        return Ok(None);
    };
    let mut options = sentry_options();
    options.dsn = Some(
        dsn.parse()
            .map_err(|e| format!("PLI_SENTRY_DSN is not a DSN: {e}"))?,
    );
    Ok(Some(sentry::init(options)))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pli-server: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let _sentry = error_tracking()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let database = PathBuf::from(setting("PLI_DATABASE", "pli.db"));
    let assets = PathBuf::from(setting(
        "PLI_ASSETS",
        concat!(env!("CARGO_MANIFEST_DIR"), "/static"),
    ));
    let address = setting("PLI_ADDRESS", "127.0.0.1:3000");
    let site = site()?;
    let anonymous = anonymous()?;
    let oidc_config = oidc_config()?;
    let mailer = mailer()?;
    let storage = storage()?;
    let oidc = match oidc_config {
        Some(config) => Some(Oidc::discover(config).await?),
        None => None,
    };

    let store = Store::open(&database)?;
    let metrics = Arc::new(Metrics::default());
    serve_metrics(metrics.clone()).await?;
    tokio::spawn(purge_loop(
        store.clone(),
        mailer.clone(),
        metrics.clone(),
        storage.clone(),
    ));
    let listener = TcpListener::bind(&address).await?;
    println!("Pli listening on http://{address}");
    axum::serve(
        listener,
        app(
            store, &assets, site, oidc, mailer, anonymous, metrics, storage,
        )
        .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(terminated())
    .await?;
    Ok(())
}
