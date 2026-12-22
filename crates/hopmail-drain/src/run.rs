//! Starting the drain: everything `hopmail-drain run` runs, wired together.

use std::sync::Arc;

use hopmail_core::config::DrainConfig;
use hopmail_core::hash::HashKey;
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
    let link = crate::link::prepare(&cfg.link, cfg.concurrency)?;
    hopmail_core::cli::create_private_dir(&cfg.data_dir)
        .map_err(|e| format!("drain.data_dir {}: {e}", cfg.data_dir.display()))?;
    // The drain's own key for recipient hashes in its logs, never the relay's.
    let hash = HashKey::load_or_create(&cfg.data_dir.join("hash.key"))?;
    let proc = Processor::new(
        opener,
        downstream,
        cfg.junk_header.clone(),
        headers,
        cfg.deliver.fallback.clone(),
        metrics.clone(),
        hash,
    )
    .shared();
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
    if let Err(e) = custody.take_back(|b| proc.id_of(b)).await {
        metrics.error(hopmail_core::telemetry::kind::SPOOL_IO);
        tracing::error!(kind = hopmail_core::telemetry::kind::SPOOL_IO, error = %e, "couldn't read the returned messages");
    }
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
        let limits = crate::worker::Limits {
            refused_max: cfg.refused_max.map(hopmail_core::units::ByteSize::bytes),
            deferred_room: cfg.deferred_room.bytes(),
            deferred_max: cfg
                .deliver
                .fallback
                .is_some()
                .then(|| cfg.deferred_max.get()),
        };
        tasks.spawn(async move {
            crate::worker::run(custody, proc, n, retry, limits, metrics, stop).await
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use hopmail_core::config::DrainFile;
    use hopmail_core::seal::generate;
    use hopmail_core::secret::ExposeSecret as _;

    /// A drain config opening with `drain.key` in `dir`, with the given stanza counts and
    /// re-seal keys. Nothing it names past the identities exists: `prepare` must refuse first.
    fn config(dir: &std::path::Path, expect: &str, reseal: &[String]) -> DrainConfig {
        let reseal = reseal
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let toml = format!(
            r#"
[drain]
data_dir = "{data}"
identities = ["{id}"]
expect_stanzas = {expect}
seal_recipients = [{reseal}]
deliver = {{ smtp = "127.0.0.1:1" }}

[drain.link]
relay = "127.0.0.1:1"
key = "{dir}/link.key"
relay_key = "ed25519:s8M0iVVph97jCFtITCw3iC8NefAFb+J256Wun2D3NWU="
"#,
            data = dir.join("data").display(),
            id = dir.join("drain.key").display(),
            dir = dir.display(),
        );
        DrainFile::parse(&toml).unwrap().drain
    }

    fn refusal(cfg: &DrainConfig) -> String {
        prepare(cfg, &mut Registry::default())
            .map(|_| ())
            .unwrap_err()
    }

    #[test]
    fn refuses_to_reseal_what_it_could_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let (drain, recovery, other) = (generate(), generate(), generate());
        std::fs::write(dir.path().join("drain.key"), drain.identity.expose_secret()).unwrap();

        // Three keys, but only two stanzas are accepted: re-sealed fields wouldn't open.
        let three = [
            drain.recipient.clone(),
            recovery.recipient.clone(),
            other.recipient.clone(),
        ];
        let e = refusal(&config(dir.path(), "2", &three));
        assert!(
            e.contains("holds 3 keys, which isn't one of drain.expect_stanzas"),
            "{e}"
        );

        // The right count, but none of them is the drain's own key.
        let foreign = [recovery.recipient, other.recipient];
        let e = refusal(&config(dir.path(), "[2, 3]", &foreign));
        assert!(e.contains("holds none of drain.identities' keys"), "{e}");
        assert!(
            !dir.path().join("data").exists(),
            "refused before anything was created"
        );
    }
}
