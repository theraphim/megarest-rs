//! Server-Sent Events (SSE) fragment streaming with `Notify` coalescing, keepalives,
//! completion events (`event: done`), and graceful `shutdown_rx` termination.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderName, HeaderValue, Method, Response, StatusCode};
use tokio::sync::{Notify, mpsc, watch};

use crate::http::handlers::MegaBody;
use crate::http::telemetry::SseStreamGuard;

pub const DEFAULT_SSE_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_SSE_MIN_INTERVAL: Duration = Duration::from_millis(250);
pub const DEFAULT_SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

#[derive(Clone, Copy)]
pub struct SseTimings {
    pub poll_interval: Duration,
    pub min_interval: Duration,
    pub keepalive_interval: Duration,
}

impl Default for SseTimings {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_SSE_POLL_INTERVAL,
            min_interval: DEFAULT_SSE_MIN_INTERVAL,
            keepalive_interval: DEFAULT_SSE_KEEPALIVE_INTERVAL,
        }
    }
}

pub enum SseRender {
    Live(String),
    Done(String),
}

fn attach_sse_headers(resp: &mut Response<MegaBody>) {
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

fn format_sse_data(html: &str) -> Bytes {
    let encoded = serde_json::to_string(html).unwrap_or_else(|_| "\"\"".to_string());
    Bytes::from(format!("data: {encoded}\n\n"))
}

pub fn stream_html_sse<F, Fut>(
    method: &Method,
    timings: SseTimings,
    notifiers: Vec<Arc<Notify>>,
    shutdown_rx: watch::Receiver<bool>,
    telemetry_guard: Option<SseStreamGuard>,
    mut render: F,
) -> Response<MegaBody>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<String, String>> + Send,
{
    stream_sse(
        method,
        timings,
        notifiers,
        shutdown_rx,
        telemetry_guard,
        move || {
            let fut = render();
            async move { fut.await.map(SseRender::Live) }
        },
    )
}

pub fn stream_sse<F, Fut>(
    method: &Method,
    timings: SseTimings,
    notifiers: Vec<Arc<Notify>>,
    mut shutdown_rx: watch::Receiver<bool>,
    telemetry_guard: Option<SseStreamGuard>,
    mut render: F,
) -> Response<MegaBody>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<SseRender, String>> + Send,
{
    if *method != Method::GET && *method != Method::HEAD {
        let mut resp = Response::new(MegaBody::full("method not allowed\n"));
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(http::header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return resp;
    }

    if *method == Method::HEAD {
        let mut resp = Response::new(MegaBody::empty());
        *resp.status_mut() = StatusCode::OK;
        attach_sse_headers(&mut resp);
        return resp;
    }

    let (tx, rx) = mpsc::channel::<Bytes>(16);
    let mut resp = Response::new(MegaBody::Channel(rx));
    *resp.status_mut() = StatusCode::OK;
    attach_sse_headers(&mut resp);

    if *shutdown_rx.borrow() {
        return resp;
    }

    let poll_interval = if timings.poll_interval.is_zero() {
        DEFAULT_SSE_POLL_INTERVAL
    } else {
        timings.poll_interval
    };
    let min_interval = timings.min_interval;
    let keepalive_interval = if timings.keepalive_interval.is_zero() {
        DEFAULT_SSE_KEEPALIVE_INTERVAL
    } else {
        timings.keepalive_interval
    };

    tokio::spawn(async move {
        let _stream_guard = telemetry_guard;
        let (local_cancel_tx, local_cancel_rx) = watch::channel(false);
        let (wake_tx, wake_rx) = mpsc::channel::<()>(1);

        for notify in &notifiers {
            let notify = Arc::clone(notify);
            let wtx = wake_tx.clone();
            let mut cancel_rx = local_cancel_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = notify.notified() => {
                            let _ = wtx.try_send(());
                        }
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                break;
                            }
                        }
                        _ = wtx.closed() => break,
                    }
                }
            });
        }
        let mut wake_rx_opt = if notifiers.is_empty() {
            None
        } else {
            Some(wake_rx)
        };
        drop(wake_tx);

        let mut last_sent = match render().await {
            Ok(SseRender::Live(html)) => {
                if tx.send(format_sse_data(&html)).await.is_err() {
                    let _ = local_cancel_tx.send(true);
                    return;
                }
                html
            }
            Ok(SseRender::Done(html)) => {
                let _ = tx.send(format_sse_data(&html)).await;
                let _ = tx.send(Bytes::from_static(b"event: done\ndata: \"\"\n\n")).await;
                let _ = local_cancel_tx.send(true);
                return;
            }
            Err(_) => {
                let _ = local_cancel_tx.send(true);
                return;
            }
        };

        let mut poll = tokio::time::interval_at(
            tokio::time::Instant::now() + poll_interval,
            poll_interval,
        );
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut keepalive = tokio::time::interval_at(
            tokio::time::Instant::now() + keepalive_interval,
            keepalive_interval,
        );
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let wake_fut = async {
                match wake_rx_opt.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tx.closed() => {
                    break;
                }
                maybe_wake = wake_fut => {
                    let Some(()) = maybe_wake else {
                        wake_rx_opt = None;
                        continue;
                    };
                    if !min_interval.is_zero() {
                        let sleep = tokio::time::sleep(min_interval);
                        tokio::pin!(sleep);
                        tokio::select! {
                            _ = &mut sleep => {}
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tx.closed() => {
                                break;
                            }
                        }
                        if let Some(rx) = wake_rx_opt.as_mut() {
                            while rx.try_recv().is_ok() {}
                        }
                    }
                    match render().await {
                        Ok(SseRender::Live(html)) => {
                            if html != last_sent {
                                if tx.send(format_sse_data(&html)).await.is_err() {
                                    break;
                                }
                                last_sent = html;
                            }
                        }
                        Ok(SseRender::Done(html)) => {
                            if html != last_sent {
                                let _ = tx.send(format_sse_data(&html)).await;
                            }
                            let _ = tx.send(Bytes::from_static(b"event: done\ndata: \"\"\n\n")).await;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                _ = poll.tick() => {
                    match render().await {
                        Ok(SseRender::Live(html)) => {
                            if html != last_sent {
                                if tx.send(format_sse_data(&html)).await.is_err() {
                                    break;
                                }
                                last_sent = html;
                            }
                        }
                        Ok(SseRender::Done(html)) => {
                            if html != last_sent {
                                let _ = tx.send(format_sse_data(&html)).await;
                            }
                            let _ = tx.send(Bytes::from_static(b"event: done\ndata: \"\"\n\n")).await;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
            }
        }

        let _ = local_cancel_tx.send(true);
    });

    resp
}
