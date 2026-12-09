use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const PROMETHEUS_TEXT: &str = "text/plain; version=0.0.4";

#[derive(Default)]
pub struct Metrics {
    team_created: AtomicU64,
    anonymous_created: AtomicU64,
    anonymous_bytes: AtomicU64,
    read: AtomicU64,
    expired: AtomicU64,
    drops: AtomicU64,
}

fn add(counter: &AtomicU64, amount: usize) {
    counter.fetch_add(amount as u64, Ordering::Relaxed);
}

impl Metrics {
    pub(crate) fn created_by_team(&self) {
        add(&self.team_created, 1);
    }

    pub(crate) fn created_anonymously(&self, bytes: usize) {
        add(&self.anonymous_created, 1);
        add(&self.anonymous_bytes, bytes);
    }

    pub(crate) fn read(&self) {
        add(&self.read, 1);
    }

    pub(crate) fn expired(&self, secrets: usize) {
        add(&self.expired, secrets);
    }

    pub(crate) fn drop_received(&self) {
        add(&self.drops, 1);
    }

    fn render(&self) -> String {
        let value = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        format!(
            "# TYPE pli_secrets_created_total counter\n\
             pli_secrets_created_total{{origin=\"team\"}} {}\n\
             pli_secrets_created_total{{origin=\"anonymous\"}} {}\n\
             # TYPE pli_secrets_read_total counter\n\
             pli_secrets_read_total {}\n\
             # TYPE pli_secrets_expired_total counter\n\
             pli_secrets_expired_total {}\n\
             # TYPE pli_anonymous_bytes_total counter\n\
             pli_anonymous_bytes_total {}\n\
             # TYPE pli_drops_received_total counter\n\
             pli_drops_received_total {}\n",
            value(&self.team_created),
            value(&self.anonymous_created),
            value(&self.read),
            value(&self.expired),
            value(&self.anonymous_bytes),
            value(&self.drops),
        )
    }
}

async fn scrape(State(metrics): State<Arc<Metrics>>) -> impl IntoResponse {
    ([(CONTENT_TYPE, PROMETHEUS_TEXT)], metrics.render())
}

pub fn metrics_app(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(metrics)
}
