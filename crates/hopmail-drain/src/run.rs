//! Starting the drain: everything `hopmail-drain run` runs, wired together.

use std::sync::Arc;

use hopmail_core::config::DrainConfig;
use hopmail_core::seal::{Opener, Recipients};
use prometheus_client::registry::Registry;
use tokio::sync::watch;
use tracing::{error, info};

/// What `run` needs, loaded and checked by [`prepare`].
pub struct Prepared {
    /// Opens and delivers.
    pub proc: Arc<Processor>,
    /// Messages taken from the relay, not yet delivered.
    pub custody: Custody,
    /// Metrics.
    pub metrics: DrainMetrics,
    /// The QUIC client config for the link.
    pub link: quinn::ClientConfig,
    /// Seals the relay's stored fields again, when it asks.
    pub resealer: Arc<Resealer>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared").finish_non_exhaustive()
    }
}

use crate::custody::Custody;
use crate::deliver::Downstream;
use crate::link::Resealer;
use crate::metrics::DrainMetrics;
use crate::process::Processor;

/// Loads keys and checks the config; fails before anything listens or connects.
pub fn prepare(cfg: &DrainConfig, registry: &mut Registry) -> Result<Prepared, String> {
    let opener = Arc::new(
        Opener::load(&cfg.identities, cfg.expect_stanzas.counts())
            .map_err(|e| format!("drain.identities: {e}"))?,
    );
    let reseal_to = if cfg.seal_recipients.is_empty() {
        None
    } else {
        let r = Recipients::load(&cfg.seal_recipients)
            .map_err(|e| format!("drain.seal_recipients: {e}"))?;
        // Anything sealed again must still open here.
        if !cfg.expect_stanzas.counts().contains(&r.len()) {
            return Err(format!(
                "drain.seal_recipients holds {} keys, which isn't one of drain.expect_stanzas",
                r.len()
            ));
        }
        let own = opener.public_keys();
        if !r.keys().iter().any(|k| own.contains(k)) {
            return Err(
                "drain.seal_recipients holds none of drain.identities' keys: what the drain seals again it couldn't open".into(),
            );
        }
        Some(r)
    };
    let resealer = Arc::new(Resealer::new(Arc::clone(&opener), reseal_to));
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
    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| format!("drain.data_dir {}: {e}", cfg.data_dir.display()))?;
    let custody = Custody::open(&cfg.data_dir).map_err(|e| e.to_string())?;
    Ok(Prepared {
        proc,
        custody,
        metrics,
        link,
        resealer,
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
        custody,
        metrics,
        link,
        resealer,
    } = prepared;
    let mut tasks = tokio::task::JoinSet::new();
    {
        let (stop, custody, metrics) = (shutdown.clone(), custody.clone(), metrics.clone());
        tasks.spawn(async move {
            let max_sealed = hopmail_core::memory::sealed_limit(cfg.max_message_size.bytes());
            crate::link::run(link, cfg.link, max_sealed, custody, resealer, metrics, stop).await;
            Ok(())
        });
    }
    {
        let stop = shutdown.clone();
        let (n, retry) = (cfg.concurrency as usize, cfg.retry_interval.get());
        tasks.spawn(async move {
            crate::worker::run(custody, proc, n, retry, metrics, stop).await;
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
