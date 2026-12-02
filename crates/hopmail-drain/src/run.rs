//! Starting the drain: everything `hopmail-drain run` runs, wired together.

use std::sync::Arc;

use hopmail_core::config::DrainConfig;
use hopmail_core::seal::Opener;
use prometheus_client::registry::Registry;
use tokio::sync::watch;
use tracing::{error, info};

/// What `run` needs, loaded and checked by [`prepare`].
pub struct Prepared {
    /// Opens and delivers.
    pub proc: Arc<Processor>,
    /// Metrics.
    pub metrics: DrainMetrics,
    /// The QUIC client config for the link.
    pub link: quinn::ClientConfig,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared").finish_non_exhaustive()
    }
}

use crate::deliver::Downstream;
use crate::metrics::DrainMetrics;
use crate::process::Processor;

/// Loads keys and checks the config; fails before anything listens or connects.
pub fn prepare(cfg: &DrainConfig, registry: &mut Registry) -> Result<Prepared, String> {
    let opener = Opener::load(&cfg.identities, cfg.expect_stanzas)
        .map_err(|e| format!("drain.identities: {e}"))?;
    let downstream = Downstream::new(&cfg.deliver)?;
    let metrics = DrainMetrics::new(registry);
    let headers = cfg
        .deliver
        .add_headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let proc = Processor::new(
        opener,
        downstream,
        cfg.junk_header.clone(),
        headers,
        metrics.clone(),
    )
    .shared();
    let link = crate::link::prepare(&cfg.link, cfg.concurrency)?;
    Ok(Prepared {
        proc,
        metrics,
        link,
    })
}

/// Runs the drain until `shutdown` turns true.
pub async fn run(
    cfg: DrainConfig,
    prepared: Prepared,
    registry: Registry,
    ops: Option<std::net::SocketAddr>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let Prepared {
        proc,
        metrics,
        link,
    } = prepared;
    let mut tasks = tokio::task::JoinSet::new();
    {
        let stop = shutdown.clone();
        tasks.spawn(async move {
            crate::link::run(link, cfg.link, proc, metrics, stop).await;
            Ok(())
        });
    }
    if let Some(addr) = ops {
        let mut stop = shutdown.clone();
        let registry = Arc::new(registry);
        tasks.spawn(async move {
            hopmail_core::ops::serve(addr, registry, Arc::new(|| Ok(())), async move {
                let _ = stop.changed().await;
            })
            .await
        });
    }
    let mut first_err = None;
    while let Some(r) = tasks.join_next().await {
        let e = match r {
            Ok(Ok(())) => continue,
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        };
        error!(error = %e, "a drain component failed; shutting down");
        first_err = Some(e);
        tasks.shutdown().await;
        break;
    }
    info!("drain stopped");
    first_err.map_or(Ok(()), Err)
}
