use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::{hash_password, AuthResult};
use crate::multi_repo::RepoKey;
use crate::server::AppState;
use crate::store::{ObjectId, ObjectKind, StoreError};

const MIME_V1: &str = "application/vnd.x.restic.rest.v1";
const MIME_V2: &str = "application/vnd.x.restic.rest.v2";

/// Map store errors to HTTP status codes.
impl IntoResponse for StoreError {
    fn into_response(self) -> Response {
        let status = match &self {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            StoreError::OverwriteNotAllowed => StatusCode::FORBIDDEN,
            StoreError::ChecksumMismatch => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, self.to_string()).into_response()
    }
}

/// Extract and validate Basic Auth credentials.
fn extract_auth(headers: &HeaderMap) -> Option<(String, Vec<u8>)> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let encoded = auth.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(
        base64_decode(encoded)?
    ).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), hash_password(pass)))
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    // Simple base64 decode without pulling in another crate.
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let input = input.trim_end_matches('=');
    let bytes: Vec<u8> = input
        .bytes()
        .filter_map(|b| TABLE.iter().position(|&c| c == b).map(|p| p as u8))
        .collect();

    for chunk in bytes.chunks(4) {
        if chunk.len() >= 2 {
            out.push((chunk[0] << 2) | (chunk[1] >> 4));
        }
        if chunk.len() >= 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() >= 4 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Some(out)
}

/// Check auth for a request. Returns group/repo key plus whether delete is permitted.
fn check_request_auth(
    state: &AppState,
    headers: &HeaderMap,
    group: &str,
    is_delete: bool,
) -> Result<(), StatusCode> {
    let (username, pw_hash) = extract_auth(headers).ok_or(StatusCode::UNAUTHORIZED)?;

    let auth = state.auth.lock().unwrap();
    let auth = auth.as_ref().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    match auth.check_auth(group, &username, &pw_hash, is_delete) {
        AuthResult::Ok => Ok(()),
        AuthResult::NotFound => Err(StatusCode::NOT_FOUND),
        AuthResult::Forbidden => Err(StatusCode::FORBIDDEN),
        AuthResult::Unauthorized => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Parse object kind from URL path segment.
fn parse_kind(s: &str) -> Result<ObjectKind, StatusCode> {
    ObjectKind::from_str(s).ok_or(StatusCode::BAD_REQUEST)
}

/// Parse hex-encoded ID.
fn parse_id(s: &str) -> Result<Vec<u8>, StatusCode> {
    hex::decode(s).map_err(|_| StatusCode::BAD_REQUEST)
}

// --- Route handlers ---

#[derive(Deserialize)]
pub struct CreateQuery {
    create: Option<String>,
}

/// POST /backup/{group}/{repo}/?create=true
pub async fn handle_create_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo)): Path<(String, String)>,
    Query(q): Query<CreateQuery>,
) -> Result<StatusCode, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    if q.create.as_deref() != Some("true") {
        return Err(StatusCode::BAD_REQUEST);
    }

    let key = RepoKey { group, repo };
    state
        .multi_repo
        .create(&key)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::OK)
}

/// GET /backup/{group}/{repo}/{kind}/
pub async fn handle_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo, kind)): Path<(String, String, String)>,
) -> Result<Response, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let kind = parse_kind(&kind)?;
    let key = RepoKey {
        group,
        repo,
    };

    let repo = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let need_size = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        == Some(MIME_V2);

    let blobs = repo
        .list_blobs(kind, need_size)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.multi_repo.put_repo(&key).await;

    let (content_type, body) = if need_size {
        (MIME_V2, serde_json::to_vec(&blobs).unwrap())
    } else {
        let names: Vec<&str> = blobs.iter().map(|b| b.name.as_str()).collect();
        (MIME_V1, serde_json::to_vec(&names).unwrap())
    };

    Ok((
        [(http::header::CONTENT_TYPE, content_type)],
        body,
    )
        .into_response())
}

/// GET /backup/{group}/{repo}/{kind}/{id}
pub async fn handle_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo, kind, id)): Path<(String, String, String, String)>,
) -> Result<Response, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let kind = parse_kind(&kind)?;
    let id = parse_id(&id)?;
    let key = RepoKey { group, repo };

    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let data = repo_handle
        .get_blob(ObjectId { kind, id })
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    state.multi_repo.put_repo(&key).await;

    Ok((
        [(
            http::header::CONTENT_LENGTH,
            data.len().to_string().as_str(),
        )],
        data,
    )
        .into_response())
}

/// GET /backup/{group}/{repo}/config
pub async fn handle_get_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo)): Path<(String, String)>,
) -> Result<Response, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let key = RepoKey { group, repo };
    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let data = repo_handle
        .get_blob(ObjectId {
            kind: ObjectKind::Config,
            id: vec![],
        })
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    state.multi_repo.put_repo(&key).await;
    Ok(data.into_response())
}

/// HEAD /backup/{group}/{repo}/{kind}/{id}
pub async fn handle_head(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo, kind, id)): Path<(String, String, String, String)>,
) -> Result<Response, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let kind = parse_kind(&kind)?;
    let id = parse_id(&id)?;
    let key = RepoKey { group, repo };

    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let size = repo_handle
        .get_blob_size(ObjectId { kind, id })
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    state.multi_repo.put_repo(&key).await;

    Ok(([(http::header::CONTENT_LENGTH, size.to_string())], "").into_response())
}

/// POST /backup/{group}/{repo}/{kind}/{id}
pub async fn handle_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo, kind, id)): Path<(String, String, String, String)>,
    body: axum::body::Bytes,
) -> Result<StatusCode, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let kind = parse_kind(&kind)?;
    let id = parse_id(&id)?;
    let key = RepoKey { group, repo };

    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let result = repo_handle
        .save_blob(ObjectId { kind, id }, &body)
        .await;

    state.multi_repo.put_repo(&key).await;

    match result {
        Ok(()) => Ok(StatusCode::OK),
        Err(StoreError::OverwriteNotAllowed) => Err(StatusCode::FORBIDDEN),
        Err(StoreError::ChecksumMismatch) => Err(StatusCode::BAD_REQUEST),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// POST /backup/{group}/{repo}/config
pub async fn handle_post_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Result<StatusCode, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let key = RepoKey { group, repo };
    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let result = repo_handle
        .save_blob(
            ObjectId {
                kind: ObjectKind::Config,
                id: vec![],
            },
            &body,
        )
        .await;

    state.multi_repo.put_repo(&key).await;

    match result {
        Ok(()) => Ok(StatusCode::OK),
        Err(StoreError::OverwriteNotAllowed) => Err(StatusCode::FORBIDDEN),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// DELETE /backup/{group}/{repo}/{kind}/{id}
pub async fn handle_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo, kind, id)): Path<(String, String, String, String)>,
) -> Result<StatusCode, StatusCode> {
    let kind = parse_kind(&kind)?;

    // Lock deletes don't require delete permission.
    let is_delete = kind != ObjectKind::Locks;
    check_request_auth(&state, &headers, &group, is_delete)?;

    let id = parse_id(&id)?;
    let key = RepoKey { group, repo };

    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    repo_handle
        .delete_blob(ObjectId { kind, id })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.multi_repo.put_repo(&key).await;
    Ok(StatusCode::OK)
}

/// POST /compact/{group}/{repo}/
#[axum::debug_handler]
pub async fn handle_compact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let key = RepoKey { group, repo };
    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    repo_handle
        .compact()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.multi_repo.put_repo(&key).await;
    Ok(StatusCode::OK)
}

/// POST /verify/{group}/{repo}/
pub async fn handle_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((group, repo)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    check_request_auth(&state, &headers, &group, false)?;

    let key = RepoKey { group, repo };
    let repo_handle = state
        .multi_repo
        .get_repo(&key)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })?;

    let result = repo_handle.verify_checksums().await;
    state.multi_repo.put_repo(&key).await;
    result.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::OK)
}
