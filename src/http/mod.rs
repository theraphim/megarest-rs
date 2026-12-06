//! HTTP/1.1, HTTP/2 (`h2`/`h2c`), Unix domain socket, and TLS server machinery.

pub mod handlers;
pub mod ranges;
pub mod telemetry;
#[cfg(test)]
pub(crate) mod tests;

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use handlers::{AppState, handle_request_with_meta};
use telemetry::{ListenerKind, ListenerPolicy, PeerInfo};

#[allow(deprecated)]
pub fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Debug)]
pub struct DynamicCertResolver {
    current: ArcSwap<CertifiedKey>,
}

impl DynamicCertResolver {
    pub fn new(cert: CertifiedKey) -> Self {
        Self {
            current: ArcSwap::from_pointee(cert),
        }
    }

    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, String> {
        let ck = load_certified_key_from_pem(cert_path, key_path)?;
        Ok(Self::new(ck))
    }

    pub fn reload_from_pem_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), String> {
        let ck = load_certified_key_from_pem(cert_path, key_path)?;
        self.current.store(Arc::new(ck));
        Ok(())
    }

    pub fn swap(&self, ck: CertifiedKey) {
        self.current.store(Arc::new(ck));
    }

    pub fn current_cert(&self) -> Arc<CertifiedKey> {
        self.current.load_full()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

pub fn load_certified_key_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<CertifiedKey, String> {
    let cert_file =
        File::open(cert_path).map_err(|e| format!("open cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in {}", cert_path.display()));
    }

    let key_file =
        File::open(key_path).map_err(|e| format!("open key {}: {e}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key_der: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse key {}: {e}", key_path.display()))?
        .ok_or_else(|| format!("no private key found in {}", key_path.display()))?;

    #[allow(deprecated)]
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| format!("unsupported TLS private key {}: {e}", key_path.display()))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

pub fn build_tls_acceptor(resolver: Arc<DynamicCertResolver>) -> Result<TlsAcceptor, String> {
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

async fn serve_single_io<IO>(
    io: IO,
    state: Arc<AppState>,
    peer: PeerInfo,
    policy: ListenerPolicy,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let builder = AutoServerBuilder::new(TokioExecutor::new());
    let svc = service_fn(move |req| {
        let st = Arc::clone(&state);
        async move {
            Ok::<_, std::convert::Infallible>(handle_request_with_meta(st, req, peer, policy).await)
        }
    });
    let conn = builder.serve_connection(TokioIo::new(io), svc);
    let mut conn = pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                tracing::debug!(error = %err, "HTTP connection ended");
            }
        }
        _ = shutdown_rx.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), conn).await;
        }
    }
}

async fn drain_conns(conns: &mut tokio::task::JoinSet<()>) {
    let deadline = tokio::time::sleep(std::time::Duration::from_secs(15));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            res = conns.join_next() => {
                if res.is_none() {
                    break;
                }
            }
            _ = &mut deadline => {
                conns.abort_all();
                break;
            }
        }
    }
}

pub fn spawn_plain_tcp_listener(
    listener: TcpListener,
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_plain_tcp_listener_with_policy(
        listener,
        state,
        shutdown_rx,
        ListenerPolicy::main_storage(ListenerKind::Http, false),
    )
}

pub fn spawn_plain_tcp_listener_with_policy(
    listener: TcpListener,
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
    policy: ListenerPolicy,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut rx = shutdown_rx;
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let peer = PeerInfo {
                                is_unix: false,
                                remote_ip: Some(peer_addr.ip()),
                                is_tls: false,
                            };
                            let st = Arc::clone(&state);
                            let crx = rx.clone();
                            conns.spawn(serve_single_io(stream, st, peer, policy, crx));
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "TCP accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }
                }
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
            while conns.try_join_next().is_some() {}
        }
        drain_conns(&mut conns).await;
    })
}

pub fn spawn_tls_tcp_listener_with_policy(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
    policy: ListenerPolicy,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut rx = shutdown_rx;
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let peer = PeerInfo {
                                is_unix: false,
                                remote_ip: Some(peer_addr.ip()),
                                is_tls: true,
                            };
                            let acc = acceptor.clone();
                            let st = Arc::clone(&state);
                            let crx = rx.clone();
                            conns.spawn(async move {
                                match acc.accept(stream).await {
                                    Ok(tls_stream) => serve_single_io(tls_stream, st, peer, policy, crx).await,
                                    Err(err) => tracing::debug!(error = %err, "TLS accept failed"),
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "TLS TCP accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }
                }
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
            while conns.try_join_next().is_some() {}
        }
        drain_conns(&mut conns).await;
    })
}

pub fn spawn_unix_listener_with_policy(
    listener: UnixListener,
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
    policy: ListenerPolicy,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut rx = shutdown_rx;
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let peer = PeerInfo {
                                is_unix: true,
                                remote_ip: None,
                                is_tls: false,
                            };
                            let st = Arc::clone(&state);
                            let crx = rx.clone();
                            conns.spawn(serve_single_io(stream, st, peer, policy, crx));
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Unix socket accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }
                }
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
            while conns.try_join_next().is_some() {}
        }
        drain_conns(&mut conns).await;
    })
}
