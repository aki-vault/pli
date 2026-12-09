use reqwest::StatusCode;
use rusty_s3::actions::{CreateMultipartUpload, ListParts};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

const REQUEST_URL_TTL: Duration = Duration::from_secs(60);
pub(crate) const MAX_PARTS: u16 = 1_000;

pub struct StorageConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Debug)]
pub struct StorageError(String);

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<reqwest::Error> for StorageError {
    fn from(e: reqwest::Error) -> Self {
        StorageError(e.without_url().to_string())
    }
}

fn unexpected(e: impl fmt::Display) -> StorageError {
    StorageError(format!("unexpected S3 response: {e}"))
}

pub(crate) struct Part {
    pub(crate) number: u16,
    pub(crate) etag: String,
    pub(crate) size: u64,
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

    pub(crate) async fn start_upload(&self, key: &str) -> Result<String, StorageError> {
        let url = self
            .bucket
            .create_multipart_upload(Some(&self.credentials), key)
            .sign(REQUEST_URL_TTL);
        let response = self.http.post(url).send().await?.error_for_status()?;
        let created =
            CreateMultipartUpload::parse_response(&response.text().await?).map_err(unexpected)?;
        Ok(created.upload_id().to_string())
    }

    pub(crate) fn part_url(
        &self,
        key: &str,
        upload_id: &str,
        number: u16,
        size: Option<i64>,
        ttl: Duration,
    ) -> String {
        let mut action = self
            .bucket
            .upload_part(Some(&self.credentials), key, number, upload_id);
        if let Some(size) = size {
            action
                .headers_mut()
                .insert("content-length", size.to_string());
        }
        action.sign(ttl).to_string()
    }

    pub(crate) async fn parts(
        &self,
        key: &str,
        upload_id: &str,
    ) -> Result<Vec<Part>, StorageError> {
        let mut action = self
            .bucket
            .list_parts(Some(&self.credentials), key, upload_id);
        action.set_max_parts(MAX_PARTS);
        let url = action.sign(REQUEST_URL_TTL);
        let response = self.http.get(url).send().await?.error_for_status()?;
        let listed = ListParts::parse_response(&response.text().await?).map_err(unexpected)?;
        if listed.next_part_number_marker.is_some() {
            return Err(unexpected("more parts than allowed"));
        }
        Ok(listed
            .parts
            .into_iter()
            .map(|part| Part {
                number: part.number,
                etag: part.etag,
                size: part.size,
            })
            .collect())
    }

    pub(crate) async fn complete_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[Part],
    ) -> Result<(), StorageError> {
        let action = self.bucket.complete_multipart_upload(
            Some(&self.credentials),
            key,
            upload_id,
            parts.iter().map(|part| part.etag.as_str()),
        );
        let url = action.sign(REQUEST_URL_TTL);
        let response = self
            .http
            .post(url)
            .body(action.body())
            .send()
            .await?
            .error_for_status()?;
        if response.text().await?.contains("<Error>") {
            return Err(unexpected("the upload could not be completed"));
        }
        Ok(())
    }

    pub async fn abort_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError> {
        let url = self
            .bucket
            .abort_multipart_upload(Some(&self.credentials), key, upload_id)
            .sign(REQUEST_URL_TTL);
        let response = self.http.delete(url).send().await?;
        if response.status() != StatusCode::NOT_FOUND {
            response.error_for_status()?;
        }
        Ok(())
    }

    pub(crate) fn download_url(&self, key: &str, ttl: Duration) -> String {
        let action = self.bucket.get_object(Some(&self.credentials), key);
        action.sign(ttl).to_string()
    }

    pub async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let url = self
            .bucket
            .delete_object(Some(&self.credentials), key)
            .sign(REQUEST_URL_TTL);
        self.http.delete(url).send().await?.error_for_status()?;
        Ok(())
    }
}
