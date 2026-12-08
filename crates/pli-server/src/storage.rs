use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::sync::Arc;
use std::time::Duration;

const DELETE_URL_TTL: Duration = Duration::from_secs(60);

pub struct StorageConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Clone)]
pub struct Storage {
    bucket: Arc<Bucket>,
    credentials: Arc<Credentials>,
    http: reqwest::Client,
}

impl Storage {
    pub fn new(config: StorageConfig) -> Result<Self, String> {
        let endpoint = config
            .endpoint
            .parse()
            .map_err(|e| format!("PLI_S3_ENDPOINT is not a URL: {e}"))?;
        let bucket = Bucket::new(endpoint, UrlStyle::Path, config.bucket, config.region)
            .map_err(|e| format!("PLI_S3_ENDPOINT: {e}"))?;
        Ok(Storage {
            bucket: Arc::new(bucket),
            credentials: Arc::new(Credentials::new(config.access_key, config.secret_key)),
            http: reqwest::Client::new(),
        })
    }

    pub(crate) fn origin(&self) -> String {
        self.bucket.base_url().origin().ascii_serialization()
    }

    pub(crate) fn upload_url(&self, key: &str, ttl: Duration) -> String {
        let action = self.bucket.put_object(Some(&self.credentials), key);
        action.sign(ttl).to_string()
    }

    pub(crate) fn download_url(&self, key: &str, ttl: Duration) -> String {
        let action = self.bucket.get_object(Some(&self.credentials), key);
        action.sign(ttl).to_string()
    }

    pub async fn delete(&self, key: &str) -> Result<(), reqwest::Error> {
        let url = self
            .bucket
            .delete_object(Some(&self.credentials), key)
            .sign(DELETE_URL_TTL);
        self.http.delete(url).send().await?.error_for_status()?;
        Ok(())
    }
}
