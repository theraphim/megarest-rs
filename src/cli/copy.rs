//! Parallel diff-based repository copier (`megarest copy <src> <dst>`).

use std::collections::HashSet;
use std::io::IsTerminal;
use std::sync::Arc;

use anyhow::{Context, bail};
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use percent_encoding::percent_decode_str;
use reqwest::header::{ACCEPT, CONTENT_LENGTH};
use sha2::{Digest, Sha256};

const RESTIC_V1_ACCEPT: &str = "application/vnd.x.restic.rest.v1";
const COPY_KINDS: [&str; 4] = ["keys", "snapshots", "index", "data"];

#[derive(Debug, Clone)]
pub struct CopyOptions {
    pub source: String,
    pub dest: String,
    pub concurrency: usize,
    pub verify: bool,
    pub create: bool,
    pub src_pass_env: Option<String>,
    pub dst_pass_env: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopySummary {
    pub copied_config: bool,
    pub skipped_config: bool,
    pub copied_objects: u64,
    pub skipped_objects: u64,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    base: String,
    username: Option<String>,
    password: Option<String>,
}

impl Endpoint {
    /// Parses a repository HTTP/HTTPS URL, strips credentials from `base` so logs never leak
    /// passwords, and applies optional environment password override.
    pub fn parse(raw: &str, env_pass: Option<&str>) -> anyhow::Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            bail!("repository URL must not be empty");
        }
        let mut parsed =
            url::Url::parse(trimmed).with_context(|| format!("invalid URL {trimmed:?}"))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => bail!("unsupported URL scheme {other:?} (expected http or https)"),
        }
        if parsed.host_str().is_none() {
            bail!("repository URL missing host");
        }

        let has_user = !parsed.username().is_empty() || parsed.password().is_some();
        let username = has_user.then(|| {
            percent_decode_str(parsed.username())
                .decode_utf8_lossy()
                .into_owned()
        });
        let mut password = parsed.password().map(|p| {
            percent_decode_str(p)
                .decode_utf8_lossy()
                .into_owned()
        });
        if let Some(ep) = env_pass
            && !ep.is_empty()
        {
            password = Some(ep.to_string());
        }

        parsed
            .set_username("")
            .map_err(|()| anyhow::anyhow!("failed to clear URL username"))?;
        parsed
            .set_password(None)
            .map_err(|()| anyhow::anyhow!("failed to clear URL password"))?;
        parsed.set_query(None);
        parsed.set_fragment(None);

        let base = parsed.as_str().trim_end_matches('/').to_string();
        Ok(Self {
            base,
            username,
            password,
        })
    }

    /// Credential-free URL safe to include in logs and error messages.
    pub fn masked_url(&self) -> &str {
        &self.base
    }

    fn url(&self, suffix: &str) -> String {
        let s = suffix.trim_start_matches('/');
        if s.is_empty() {
            self.base.clone()
        } else {
            format!("{}/{}", self.base, s)
        }
    }

    fn apply_auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.username {
            Some(user) => rb.basic_auth(user, self.password.as_deref()),
            None => rb,
        }
    }

    fn get(&self, client: &reqwest::Client, suffix: &str) -> reqwest::RequestBuilder {
        self.apply_auth(client.get(self.url(suffix)))
    }

    fn head(&self, client: &reqwest::Client, suffix: &str) -> reqwest::RequestBuilder {
        self.apply_auth(client.head(self.url(suffix)))
    }

    fn post(&self, client: &reqwest::Client, suffix: &str) -> reqwest::RequestBuilder {
        self.apply_auth(client.post(self.url(suffix)))
    }
}

enum CopyOneOutcome {
    Copied(u64),
    Skipped,
}

async fn list_ids(
    client: &reqwest::Client,
    ep: &Endpoint,
    role: &str,
    kind: &str,
    allow_missing_hint: bool,
) -> anyhow::Result<Vec<String>> {
    let resp = ep
        .get(client, &format!("{kind}/"))
        .header(ACCEPT, RESTIC_V1_ACCEPT)
        .send()
        .await
        .with_context(|| format!("listing {kind} on {role} {}", ep.masked_url()))?;

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        bail!(
            "authentication failed against {role} {} while listing {kind}: HTTP {status}",
            ep.masked_url()
        );
    }
    if allow_missing_hint && status == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "{role} repository {} does not exist (pass --create to initialize): HTTP {status}",
            ep.masked_url()
        );
    }
    if !status.is_success() {
        bail!(
            "failed listing {kind} on {role} {}: HTTP {status}",
            ep.masked_url()
        );
    }

    let body = resp
        .bytes()
        .await
        .with_context(|| format!("reading {kind} list body from {role} {}", ep.masked_url()))?;
    let ids: Vec<String> = serde_json::from_slice(&body)
        .with_context(|| format!("decoding {kind} JSON list from {role} {}", ep.masked_url()))?;
    Ok(ids)
}

async fn copy_one_object(
    client: &reqwest::Client,
    src: &Endpoint,
    dst: &Endpoint,
    kind: &str,
    id: &str,
    verify: bool,
) -> anyhow::Result<CopyOneOutcome> {
    let rel = format!("{kind}/{id}");
    let mut resp = src
        .get(client, &rel)
        .send()
        .await
        .with_context(|| format!("GET {}/{rel}", src.masked_url()))?;

    let status = resp.status();
    if !status.is_success() {
        bail!("GET {}/{rel} failed: HTTP {status}", src.masked_url());
    }

    let hint = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(64 * 1024 * 1024))
        .unwrap_or(0);
    let mut payload = Vec::with_capacity(hint);
    let mut hasher = verify.then(Sha256::new);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading body {}/{rel}", src.masked_url()))?
    {
        if let Some(ref mut h) = hasher {
            h.update(&chunk);
        }
        payload.extend_from_slice(&chunk);
    }

    if let Some(h) = hasher {
        let actual = hex::encode(h.finalize());
        if actual != id {
            bail!(
                "SHA-256 verification failed for {}/{rel}: expected {id}, got {actual}",
                src.masked_url()
            );
        }
    }

    let len = payload.len() as u64;
    let post_resp = dst
        .post(client, &rel)
        .header(CONTENT_LENGTH, len.to_string())
        .body(payload)
        .send()
        .await
        .with_context(|| format!("POST {}/{rel}", dst.masked_url()))?;

    let post_status = post_resp.status();
    match post_status {
        reqwest::StatusCode::OK => Ok(CopyOneOutcome::Copied(len)),
        // Destination auth was already verified by GET {dst}/keys/; 403 here indicates immutable race.
        reqwest::StatusCode::FORBIDDEN => Ok(CopyOneOutcome::Skipped),
        reqwest::StatusCode::UNAUTHORIZED => {
            bail!(
                "authentication failed writing {}/{rel}: HTTP {post_status}",
                dst.masked_url()
            )
        }
        other => bail!("POST {}/{rel} failed: HTTP {other}", dst.masked_url()),
    }
}

/// Copies repository config and missing `keys`/`snapshots`/`index`/`data` blobs from
/// `opts.source` to `opts.dest`, skipping `locks` and already-present objects.
pub async fn run_copy(opts: CopyOptions) -> anyhow::Result<CopySummary> {
    if opts.concurrency == 0 {
        bail!("--concurrency must be >= 1");
    }

    crate::http::install_crypto_provider();
    let src = Arc::new(Endpoint::parse(
        &opts.source,
        opts.src_pass_env.as_deref(),
    )?);
    let dst = Arc::new(Endpoint::parse(&opts.dest, opts.dst_pass_env.as_deref())?);

    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .build()
        .context("build HTTP client")?;

    tracing::info!(
        source = src.masked_url(),
        dest = dst.masked_url(),
        concurrency = opts.concurrency,
        verify = opts.verify,
        create = opts.create,
        "starting megarest copy"
    );

    // 1. Source auth probe + read repository `config` singleton.
    let cfg_resp = src
        .get(&client, "config")
        .send()
        .await
        .with_context(|| format!("probing source config {}", src.masked_url()))?;
    let cfg_status = cfg_resp.status();
    if cfg_status == reqwest::StatusCode::UNAUTHORIZED || cfg_status == reqwest::StatusCode::FORBIDDEN
    {
        bail!(
            "authentication failed against source {}: HTTP {cfg_status}",
            src.masked_url()
        );
    }
    if cfg_status == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "source repository {} is not initialized (GET config returned 404 Not Found)",
            src.masked_url()
        );
    }
    if !cfg_status.is_success() {
        bail!(
            "failed fetching source config from {}: HTTP {cfg_status}",
            src.masked_url()
        );
    }
    let cfg_bytes = cfg_resp
        .bytes()
        .await
        .with_context(|| format!("reading source config {}", src.masked_url()))?;

    // 2. Optional destination creation.
    if opts.create {
        let create_resp = dst
            .post(&client, "?create=true")
            .header(CONTENT_LENGTH, "0")
            .send()
            .await
            .with_context(|| format!("creating destination {}", dst.masked_url()))?;
        let st = create_resp.status();
        if st == reqwest::StatusCode::UNAUTHORIZED || st == reqwest::StatusCode::FORBIDDEN {
            bail!(
                "authentication failed creating destination {}: HTTP {st}",
                dst.masked_url()
            );
        }
        if st != reqwest::StatusCode::OK && st != reqwest::StatusCode::CONFLICT {
            bail!(
                "failed creating destination {}: HTTP {st}",
                dst.masked_url()
            );
        }
    }

    // 3. Dedicated destination auth probe BEFORE any POST (so 403 later never hides bad creds).
    let dst_keys_list = list_ids(&client, &dst, "destination", "keys", true).await?;
    let dst_keys_set: HashSet<String> = dst_keys_list.into_iter().collect();

    let mut summary = CopySummary::default();

    // 4. Copy `config` only if absent on destination.
    let head_resp = dst
        .head(&client, "config")
        .send()
        .await
        .with_context(|| format!("HEAD {}/config", dst.masked_url()))?;
    let head_st = head_resp.status();
    if head_st == reqwest::StatusCode::OK {
        summary.skipped_config = true;
    } else if head_st == reqwest::StatusCode::NOT_FOUND {
        let len = cfg_bytes.len() as u64;
        let post_cfg = dst
            .post(&client, "config")
            .header(CONTENT_LENGTH, len.to_string())
            .body(cfg_bytes)
            .send()
            .await
            .with_context(|| format!("POST {}/config", dst.masked_url()))?;
        let pst = post_cfg.status();
        if pst == reqwest::StatusCode::OK {
            summary.copied_config = true;
            summary.bytes_transferred += len;
        } else if pst == reqwest::StatusCode::FORBIDDEN {
            summary.skipped_config = true;
        } else {
            bail!("POST {}/config failed: HTTP {pst}", dst.masked_url());
        }
    } else if head_st == reqwest::StatusCode::UNAUTHORIZED
        || head_st == reqwest::StatusCode::FORBIDDEN
    {
        bail!(
            "authentication failed checking {}/config: HTTP {head_st}",
            dst.masked_url()
        );
    } else {
        bail!("HEAD {}/config failed: HTTP {head_st}", dst.masked_url());
    }

    // 5. Diff and copy object kinds in strict order, skipping `locks`.
    let stderr_tty = std::io::stderr().is_terminal();
    for kind in COPY_KINDS {
        let src_ids = list_ids(&client, &src, "source", kind, false).await?;
        let dst_set: HashSet<String> = if kind == "keys" {
            dst_keys_set.clone()
        } else {
            list_ids(&client, &dst, "destination", kind, false)
                .await?
                .into_iter()
                .collect()
        };

        let missing: Vec<String> = src_ids
            .iter()
            .filter(|id| !dst_set.contains(*id))
            .cloned()
            .collect();
        let pre_skipped = (src_ids.len() - missing.len()) as u64;
        summary.skipped_objects += pre_skipped;

        if missing.is_empty() {
            tracing::info!(
                kind,
                skipped = pre_skipped,
                "object type already synchronized"
            );
            continue;
        }

        let draw_target = if stderr_tty {
            ProgressDrawTarget::stderr()
        } else {
            ProgressDrawTarget::hidden()
        };
        let pb = ProgressBar::with_draw_target(Some(missing.len() as u64), draw_target);
        pb.set_style(
            ProgressStyle::with_template("{prefix:10} [{bar:30}] {pos}/{len} ({eta})")
                .unwrap_or_else(|_| ProgressStyle::default_bar()),
        );
        pb.set_prefix(kind.to_string());

        let total_missing = missing.len();
        let client_ref = &client;
        let src_ref = &src;
        let dst_ref = &dst;
        let verify = opts.verify;

        let mut tasks = stream::iter(missing.into_iter().map(|id| async move {
            copy_one_object(client_ref, src_ref, dst_ref, kind, &id, verify).await
        }))
        .buffer_unordered(opts.concurrency);

        while let Some(res) = tasks.next().await {
            let outcome = res?;
            match outcome {
                CopyOneOutcome::Copied(n) => {
                    summary.copied_objects += 1;
                    summary.bytes_transferred += n;
                }
                CopyOneOutcome::Skipped => {
                    summary.skipped_objects += 1;
                }
            }
            pb.inc(1);
        }
        pb.finish_and_clear();

        tracing::info!(
            kind,
            total_src = total_missing as u64 + pre_skipped,
            skipped = pre_skipped,
            "finished copying object type"
        );
    }

    Ok(summary)
}
