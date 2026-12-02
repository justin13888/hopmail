//! Starting the drain: everything `hopmail-drain run` runs, wired together.

use std::sync::Arc;

use hopmail_core::config::{DrainConfig, Transport};
use hopmail_core::seal::Opener;
use prometheus_client::registry::Registry;
use tokio::sync::watch;
use tracing::{error, info};

use crate::deliver::Downstream;
use crate::metrics::DrainMetrics;
use crate::process::Processor;

/// Loads keys and checks the config; fails before anything listens or connects.
pub fn prepare(
    cfg: &DrainConfig,
    registry: &mut Registry,
) -> Result<(Arc<Processor>, DrainMetrics), String> {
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
    Ok((proc, metrics))
}

/// Runs the drain until `shutdown` turns true.
pub async fn run(
    cfg: DrainConfig,
    proc: Arc<Processor>,
    metrics: DrainMetrics,
    registry: Registry,
    ops: Option<std::net::SocketAddr>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut tasks = tokio::task::JoinSet::new();
    match cfg.transport {
        Transport::Pull => {
            let (Some(base), Some(ca)) = (cfg.queue.clone(), cfg.queue_ca.clone()) else {
                return Err("transport pull needs drain.queue and drain.queue_ca".into());
            };
            let client = hopmail_core::tls::mtls_http_client(
                &ca,
                &cfg.cert,
                &cfg.key,
                std::time::Duration::from_secs(120),
            )
            .map_err(|e| format!("drain TLS: {e}"))?;
            let pull = crate::pull::Pull {
                base,
                batch: cfg.batch,
                poll: cfg.poll_interval.get(),
            };
            let (proc, metrics, stop) = (Arc::clone(&proc), metrics.clone(), shutdown.clone());
            tasks.spawn(async move {
                crate::pull::run(client, pull, proc, metrics, stop).await;
                Ok(())
            });
        }
        Transport::Push => {
            let (Some(listen), Some(ca)) = (cfg.push_listen, cfg.push_client_ca.clone()) else {
                return Err(
                    "transport push needs drain.push_listen and drain.push_client_ca".into(),
                );
            };
            let tls = hopmail_core::http::TlsFiles {
                cert: cfg.cert.clone(),
                key: cfg.key.clone(),
                client_ca: Some(ca),
            };
            let (proc, stop) = (Arc::clone(&proc), shutdown.clone());
            info!(addr = %listen, "push listener");
            tasks.spawn(async move {
                hopmail_core::http::serve(
                    "push",
                    hopmail_core::http::Listen::Addr(listen),
                    Some(tls),
                    || crate::push::service(Arc::clone(&proc)),
                    stop,
                )
                .await
            });
        }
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
