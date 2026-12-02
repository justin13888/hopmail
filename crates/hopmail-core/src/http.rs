//! Serving a kynos service over plain HTTP. The public API sits behind an ingress or reverse
//! proxy that terminates TLS.

use std::net::SocketAddr;
use std::time::Duration;

use kynos::router::service::Service;
use kynos::server::Server;
use kynos::server::shutdown::Shutdown;
use tokio::sync::watch;

/// Where to listen: an address, or (for tests) an already-bound listener.
#[derive(Debug)]
pub enum Listen {
    /// Bind this address.
    Addr(SocketAddr),
    /// Use this listener.
    Listener(std::net::TcpListener),
}

/// Serves `make()`'s service until `shutdown` turns true.
pub async fn serve<C: Send + Sync + 'static>(
    name: &'static str,
    listen: Listen,
    make: impl Fn() -> Result<Service<C>, String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let server = Server::new(make()?);
    let (server, addr) = match listen {
        Listen::Addr(a) => (server.bind(a), a),
        Listen::Listener(l) => {
            let a = l.local_addr().map_err(|e| e.to_string())?;
            (server.listener(l), a)
        }
    };
    let bound = server
        .graceful_shutdown(Shutdown::on(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        }))
        .shutdown_timeout(Duration::from_secs(20))
        .prepare()
        .await
        .map_err(|e| format!("{name} listener {addr}: {e}"))?;
    tracing::info!(listener = name, %addr, "listening");
    match bound.serve().await {
        Err(kynos::Error::Server(e)) if e.is_requested_shutdown() => Ok(()),
        Err(e) => Err(format!("{name}: {e}")),
        Ok(()) => Ok(()),
    }
}
