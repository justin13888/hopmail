//! Serving a kynos service, optionally over (mutual) TLS from PEM files.
//!
//! kynos takes TLS material as PEM bytes, not a live rustls config, so a certificate change is
//! picked up by restarting the listener: the files are polled every 30 seconds, and on a change
//! the server drains gracefully and comes back with the new files. A file that fails to load keeps
//! the old listener running and logs `kind = "tls"`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use kynos::router::service::Service;
use kynos::server::Server;
use kynos::server::shutdown::Shutdown;
use kynos::server::tls::{ClientCertificateConfig, TlsConfig};
use tokio::sync::watch;

/// TLS files for a listener.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    /// Server certificate chain (PEM).
    pub cert: PathBuf,
    /// Server key (PEM).
    pub key: PathBuf,
    /// If set, clients must present a certificate signed by this CA (PEM).
    pub client_ca: Option<PathBuf>,
}

impl TlsFiles {
    fn stamp(&self) -> Vec<Option<SystemTime>> {
        let m = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        [Some(&self.cert), Some(&self.key), self.client_ca.as_ref()]
            .into_iter()
            .flatten()
            .map(m)
            .collect()
    }

    fn load(&self) -> Result<TlsConfig, String> {
        let read =
            |p: &PathBuf| std::fs::read(p).map_err(|e| format!("reading {}: {e}", p.display()));
        let mut cfg = TlsConfig::from_pem(&read(&self.cert)?, &read(&self.key)?)
            .map_err(|e| e.to_string())?;
        if let Some(ca) = &self.client_ca {
            cfg = cfg.require_client_certificate(
                ClientCertificateConfig::from_pem_roots(&read(ca)?).map_err(|e| e.to_string())?,
            );
        }
        Ok(cfg)
    }
}

/// Where to listen: an address, or (for tests) an already-bound listener.
#[derive(Debug)]
pub enum Listen {
    /// Bind this address.
    Addr(SocketAddr),
    /// Use this listener for the first run; later runs rebind its address.
    Listener(std::net::TcpListener),
}

/// Serves `make()`'s service until `shutdown` turns true. `make` is called again after each
/// certificate reload.
pub async fn serve<C: Send + Sync + 'static>(
    name: &'static str,
    listen: Listen,
    tls: Option<TlsFiles>,
    make: impl Fn() -> Result<Service<C>, String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let (mut listener, addr) = match listen {
        Listen::Addr(a) => (None, a),
        Listen::Listener(l) => {
            let a = l.local_addr().map_err(|e| e.to_string())?;
            (Some(l), a)
        }
    };
    let mut tls_cfg = match &tls {
        Some(t) => Some(t.load().map_err(|e| format!("{name} TLS: {e}"))?),
        None => None,
    };
    loop {
        let stamp = tls.as_ref().map(TlsFiles::stamp);
        let mut server = Server::new(make()?);
        server = match listener.take() {
            Some(l) => server.listener(l),
            None => server.bind(addr),
        };
        if let Some(cfg) = tls_cfg.take() {
            server = server.tls(cfg);
        }
        let (reload_tx, reload_rx) = tokio::sync::oneshot::channel::<bool>();
        let watch_tls = tls.clone();
        let mut stop = shutdown.clone();
        let watcher = tokio::spawn(async move {
            let mut seen = stamp;
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = stop.changed() => { let _ = reload_tx.send(false); return; }
                    _ = tick.tick() => {
                        let Some(t) = &watch_tls else { continue };
                        let now = t.stamp();
                        if seen.as_ref() == Some(&now) {
                            continue;
                        }
                        seen = Some(now);
                        // Restart only for files that load; a half-written or bad file keeps
                        // the running listener as it is.
                        match t.load() {
                            Ok(_) => { let _ = reload_tx.send(true); return; }
                            Err(e) => tracing::error!(kind = crate::telemetry::kind::TLS, listener = name, error = %e, "changed TLS files don't load; keeping the current ones"),
                        }
                    }
                }
            }
        });
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<bool>();
        let bound = server
            .graceful_shutdown(Shutdown::on(async move {
                let reload = reload_rx.await.unwrap_or(false);
                let _ = done_tx.send(reload);
            }))
            .shutdown_timeout(Duration::from_secs(20))
            .prepare()
            .await
            .map_err(|e| format!("{name} listener {addr}: {e}"))?;
        tracing::info!(listener = name, %addr, tls = tls.is_some(), "listening");
        let served = bound.serve().await;
        watcher.abort();
        match served {
            Err(kynos::Error::Server(e)) if e.is_requested_shutdown() => {}
            Err(e) => return Err(format!("{name}: {e}")),
            Ok(()) => {}
        }
        let reload = done_rx.await.unwrap_or(false);
        if !reload || *shutdown.borrow_and_update() {
            return Ok(());
        }
        if let Some(t) = &tls {
            tls_cfg = Some(t.load().map_err(|e| format!("{name} TLS: {e}"))?);
            tracing::info!(listener = name, "TLS files changed; listener restarted");
        }
    }
}
