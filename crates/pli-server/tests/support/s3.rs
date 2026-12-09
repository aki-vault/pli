#![allow(dead_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

pub const BUCKET: &str = "pli-files";
const XML_NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

#[derive(Default)]
struct Bucket {
    objects: HashMap<String, Vec<u8>>,
    uploads: HashMap<String, (String, BTreeMap<u16, Vec<u8>>)>,
    next_upload: usize,
    reported_part_size: Option<u64>,
}

type Shared = Arc<Mutex<Bucket>>;

pub struct FakeS3 {
    pub endpoint: String,
    bucket: Shared,
}

impl FakeS3 {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let bucket = Shared::default();
        let routes = Router::new()
            .route("/{bucket}/{key}", any(object))
            .layer(DefaultBodyLimit::disable())
            .with_state(bucket.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        FakeS3 { endpoint, bucket }
    }

    pub fn object(&self, key: &str) -> Option<Vec<u8>> {
        self.bucket.lock().unwrap().objects.get(key).cloned()
    }

    pub fn put_object(&self, key: &str, bytes: &[u8]) {
        self.bucket
            .lock()
            .unwrap()
            .objects
            .insert(key.to_string(), bytes.to_vec());
    }

    pub fn pending_uploads(&self) -> usize {
        self.bucket.lock().unwrap().uploads.len()
    }

    pub fn report_every_part_as(&self, bytes: u64) {
        self.bucket.lock().unwrap().reported_part_size = Some(bytes);
    }
}

fn xml(body: String) -> Response {
    ([("content-type", "application/xml")], body).into_response()
}

async fn object(
    State(bucket): State<Shared>,
    Path((name, key)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    method: Method,
    body: Bytes,
) -> Response {
    if name != BUCKET || !query.contains_key("X-Amz-Signature") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut bucket = bucket.lock().unwrap();
    let upload_id = query.get("uploadId").cloned();
    match (method, upload_id) {
        (Method::POST, None) if query.contains_key("uploads") => {
            bucket.next_upload += 1;
            let upload_id = format!("upload-{}", bucket.next_upload);
            bucket
                .uploads
                .insert(upload_id.clone(), (key.clone(), BTreeMap::new()));
            xml(format!(
                r#"<InitiateMultipartUploadResult xmlns="{XML_NS}"><Bucket>{name}</Bucket><Key>{key}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"#
            ))
        }
        (Method::PUT, Some(upload_id)) => {
            let number: u16 = query["partNumber"].parse().unwrap();
            match bucket.uploads.get_mut(&upload_id) {
                Some((_, parts)) => {
                    parts.insert(number, body.to_vec());
                    ([("etag", format!("\"etag-{number}-{}\"", body.len()))], "").into_response()
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        (Method::GET, Some(upload_id)) => {
            let reported = bucket.reported_part_size;
            let Some((_, parts)) = bucket.uploads.get(&upload_id) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let parts: String = parts
                .iter()
                .map(|(number, part)| {
                    let size = reported.unwrap_or(part.len() as u64);
                    format!(
                        "<Part><PartNumber>{number}</PartNumber><ETag>&quot;etag-{number}-{}&quot;</ETag><LastModified>2026-12-08T00:00:00.000Z</LastModified><Size>{size}</Size></Part>",
                        part.len()
                    )
                })
                .collect();
            xml(format!(
                r#"<ListPartsResult xmlns="{XML_NS}"><MaxParts>1000</MaxParts><IsTruncated>false</IsTruncated>{parts}</ListPartsResult>"#
            ))
        }
        (Method::POST, Some(upload_id)) => {
            let Some((key, parts)) = bucket.uploads.remove(&upload_id) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let listed = String::from_utf8_lossy(&body).matches("<Part>").count();
            if listed != parts.len() {
                return StatusCode::BAD_REQUEST.into_response();
            }
            bucket
                .objects
                .insert(key, parts.into_values().flatten().collect());
            xml(format!(
                r#"<CompleteMultipartUploadResult xmlns="{XML_NS}"><ETag>"done"</ETag></CompleteMultipartUploadResult>"#
            ))
        }
        (Method::DELETE, Some(upload_id)) => match bucket.uploads.remove(&upload_id) {
            Some(_) => StatusCode::NO_CONTENT.into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        (Method::GET, None) => match bucket.objects.get(&key) {
            Some(object) => object.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        (Method::DELETE, None) => {
            bucket.objects.remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
