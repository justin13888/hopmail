//! Starting the relay: everything `hopmail-relay run` runs, wired together.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hopmail_core::config::RelayConfig;
use hopmail_core::hash::HashKey;
use hopmail_core::seal::Recipients;
use hopmail_core::telemetry::kind;
use prometheus_client::registry::Registry;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::aliases::Aliases;
use crate::limits::{Limiter, check_networks};
use crate::metrics::RelayMetrics;
use crate::model::now_ms;
use crate::smtp::Context;
use crate::spool::Spool;
use crate::store::Store;

/// Reads `data_dir/hash.key`, creating it (mode 0600) on first start.
pub fn load_hash_key(data_dir: &Path) -> Result<HashKey, String> {
    let path = data_dir.join("hash.key");
    match std::fs::read_to_string(&path).map(hopmail_core::secret::Zeroizing::new) {
        Ok(s) => HashKey::from_hex(&s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = HashKey::generate();
            hopmail_core::cli::write_private(&path, key.to_hex().as_bytes())
                .map_err(|e| format!("writing {}: {e}", path.display()))?;
            info!(path = %path.display(), "created the address hash key");
            Ok(key)
        }
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

/// Reads `relay.directory_key_file`. Never created here: a missing mount must not quietly start
/// a new, empty-looking directory.
pub fn load_directory_key(path: &Path) -> Result<HashKey, String> {
    let s = std::fs::read_to_string(path)
        .map(hopmail_core::secret::Zeroizing::new)
        .map_err(|e| {
            format!(
                "reading relay.directory_key_file {}: {e} (make one with `hopmail-relay directory-key --out FILE`)",
                path.display()
            )
        })?;
    HashKey::from_hex(s.trim()).map_err(|e| format!("relay.directory_key_file: {e}"))
}

/// What the relay's parts need from outside: how to check mail authentication. The real thing is
/// [`crate::auth::Dns`]; tests pass [`crate::auth::Offline`].
pub struct Deps {
    /// SPF/DKIM/DMARC/ARC.
    pub verify: Arc<dyn crate::auth::Verify>,
}

/// The pieces of a running relay, for the API and tests.
#[derive(Clone, Debug)]
pub struct Parts {
    /// Config.
    pub cfg: Arc<RelayConfig>,
    /// Spool.
    pub spool: Spool,
    /// Aliases.
    pub aliases: Aliases,
    /// Metrics.
    pub metrics: RelayMetrics,
    /// Keys notes and messages are sealed to.
    pub seal: Recipients,
}

/// Opens state and builds the parts. Fails on anything misconfigured, before listening.
pub fn open(cfg: &RelayConfig, registry: &mut Registry) -> Result<Parts, String> {
    if let Some(pp) = &cfg.proxy_protocol {
        check_networks(&pp.trusted).map_err(|e| format!("relay.proxy_protocol.trusted: {e}"))?;
    }
    if let Some(t) = &cfg.tls {
        check_networks(&t.exempt).map_err(|e| format!("relay.tls.exempt: {e}"))?;
    }
    hopmail_core::cli::create_private_dir(&cfg.data_dir)
        .map_err(|e| format!("creating {}: {e}", cfg.data_dir.display()))?;
    let seal = if cfg.seal.none {
        warn!("relay.seal.none is set: messages are stored as plaintext");
        Recipients::none()
    } else {
        Recipients::load(&cfg.seal.recipients).map_err(|e| format!("relay.seal.recipients: {e}"))?
    };
    let directory = load_directory_key(&cfg.directory_key_file)?;
    let store =
        Store::open(&cfg.data_dir.join("state.redb"), directory).map_err(|e| e.to_string())?;
    let limits = Arc::new(cfg.limits.clone());
    let spool = Spool::open(&cfg.data_dir, store.clone(), limits).map_err(|e| e.to_string())?;
    let classes = cfg.classes.iter().map(|c| c.name.clone()).collect();
    let aliases = Aliases::new(store, cfg.domains.clone(), classes, seal.clone())
        .keeping_history(cfg.history_days);
    let metrics = RelayMetrics::new(registry);
    Ok(Parts {
        cfg: Arc::new(cfg.clone()),
        spool,
        aliases,
        metrics,
        seal,
    })
}

/// Runs the relay until SIGTERM/SIGINT (or `shutdown` turns true).
pub async fn run(
    parts: Parts,
    deps: Deps,
    registry: Registry,
    ops: Option<std::net::SocketAddr>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let cfg = Arc::clone(&parts.cfg);
    let hash = load_hash_key(&cfg.data_dir)?;
    let mut smtp_cert = None;
    let tls = if let Some(t) = &cfg.tls {
        let cert = hopmail_core::tls::ReloadingCert::new(&t.cert, &t.key)
            .map_err(|e| format!("relay.tls: {e}"))?;
        cert.watch(Duration::from_secs(60));
        smtp_cert = Some(Arc::clone(&cert));
        Some(hopmail_core::tls::smtp_server_config(cert).map_err(|e| e.to_string())?)
    } else {
        warn!("relay.tls is unset: STARTTLS isn't offered and mail arrives in the clear");
        None
    };
    let link_server = crate::link::prepare(&cfg.link)?;
    let link = crate::link::Link::new(cfg.link.clone(), parts.metrics.clone());
    let ctx = Arc::new(Context {
        cfg: Arc::clone(&cfg),
        spool: parts.spool.clone(),
        aliases: parts.aliases.clone(),
        limiter: Limiter::new(&cfg.limits),
        verify: deps.verify,
        metrics: parts.metrics.clone(),
        hash,
        seal: parts.seal.clone(),
        tls,
        link: Some(link.clone()),
    });

    let mut tasks = tokio::task::JoinSet::new();
    if let Some(cert) = smtp_cert {
        let (verify, host, stop) = (
            Arc::clone(&ctx.verify),
            cfg.hostname.clone(),
            shutdown.clone(),
        );
        tasks.spawn(async move {
            crate::dane::watch(verify, host, cert, stop).await;
            Ok(())
        });
    }
    let smtp = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("SMTP listener {}: {e}", cfg.listen))?;
    info!(addr = %cfg.listen, hostname = %cfg.hostname, "SMTP listening");
    {
        let (ctx, stop) = (Arc::clone(&ctx), shutdown.clone());
        tasks.spawn(async move {
            crate::smtp::serve(ctx, smtp, stop).await;
            Ok(())
        });
    }
    {
        let (spool, stop) = (parts.spool.clone(), shutdown.clone());
        let seal = parts.seal.clone();
        tasks.spawn(async move { crate::link::serve(link, link_server, spool, seal, stop).await });
    }
    if let Some(api) = &cfg.api {
        let (parts, stop, api) = (parts.clone(), shutdown.clone(), api.clone());
        tasks.spawn(async move { crate::api::serve(parts, api, stop).await });
    }
    #[cfg(unix)]
    {
        let (path, aliases, spool, stop) = (
            cfg.data_dir.join("control.sock"),
            parts.aliases.clone(),
            parts.spool.clone(),
            shutdown.clone(),
        );
        tasks.spawn(async move {
            crate::control::serve(&path, aliases, spool, stop)
                .await
                .map_err(|e| format!("control socket: {e}"))
        });
    }

    let healthy = Arc::new(AtomicBool::new(true));
    {
        let (parts, healthy, stop) = (parts.clone(), Arc::clone(&healthy), shutdown.clone());
        tasks.spawn(async move {
            housekeeping(parts, healthy, stop).await;
            Ok(())
        });
    }
    if let Some(addr) = ops {
        // Ready means able to serve. Not "below high water": that's answered in-session with
        // 452, and an unready pod leaves its Service, which would also cut off the link, the one
        // thing that empties a full spool.
        let healthy = Arc::clone(&healthy);
        let ready: hopmail_core::ops::ReadyCheck = Arc::new(move || {
            if healthy.load(Ordering::Relaxed) {
                Ok(())
            } else {
                Err("spool not writable".into())
            }
        });
        let mut stop = shutdown.clone();
        let registry = Arc::new(registry);
        tasks.spawn(async move {
            hopmail_core::ops::serve(addr, registry, ready, async move {
                let _ = stop.changed().await;
            })
            .await
        });
    }

    let mut first_err = None;
    while let Some(r) = tasks.join_next().await {
        match r {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(error = %e, "a relay component failed; shutting down");
                first_err.get_or_insert(e);
                break;
            }
            Err(e) => {
                first_err.get_or_insert(e.to_string());
                break;
            }
        }
    }
    if first_err.is_some() {
        tasks.shutdown().await;
    }
    info!("relay stopped");
    first_err.map_or(Ok(()), Err)
}

/// Periodic upkeep: gauges, the age alert, pending-alias expiry, session purge, hourly history
/// arrivals, and a spool write probe for readiness.
async fn housekeeping(parts: Parts, healthy: Arc<AtomicBool>, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    let mut n: u64 = 0;
    let mut last_age_alert = 0i64;
    let mut disk_low = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => {
                parts.aliases.history().flush().await;
                return;
            }
        }
        n += 1;
        // Hourly: arrival counts become one sealed history record per user.
        if n.is_multiple_of(240) {
            parts.aliases.history().flush().await;
        }
        let now = now_ms();
        match parts.spool.usage_with_oldest().await {
            Ok(u) => {
                parts.metrics.observe_usage(&u, now);
                parts
                    .metrics
                    .inflight_memory
                    .set(i64::try_from(parts.spool.inflight_memory()).unwrap_or(i64::MAX));
                let max_age =
                    i64::try_from(parts.cfg.limits.max_age.get().as_millis()).unwrap_or(i64::MAX);
                if let Some(a) = u.oldest_arrival
                    && now - a > max_age
                    && now - last_age_alert > 3_600_000
                {
                    last_age_alert = now;
                    parts.metrics.error(kind::QUEUE_AGE);
                    error!(
                        kind = kind::QUEUE_AGE,
                        age_seconds = (now - a) / 1000,
                        "a message has been queued longer than max_age; is the drain running?"
                    );
                }
            }
            Err(e) => warn!(kind = kind::STATE_DB, error = %e, "reading spool usage"),
        }
        if let Ok(free) = parts.spool.disk_free() {
            parts
                .metrics
                .disk_free
                .set(i64::try_from(free).unwrap_or(i64::MAX));
            let l = &parts.cfg.limits;
            let low = free
                < l.min_free
                    .bytes()
                    .saturating_add(l.max_message_size.bytes());
            if low != disk_low {
                disk_low = low;
                if low {
                    parts.metrics.error(kind::QUEUE_FULL);
                    error!(
                        kind = kind::QUEUE_FULL,
                        free, "the spool's disk is nearly full; large messages get 452"
                    );
                } else {
                    info!(free, "the spool's disk has room again");
                }
            }
        }
        let probe = parts.cfg.data_dir.join("spool/tmp/.probe");
        let ok = tokio::fs::write(&probe, b"ok").await.is_ok()
            && tokio::fs::remove_file(&probe).await.is_ok();
        if healthy.swap(ok, Ordering::Relaxed) != ok {
            if ok {
                info!("spool writable again");
            } else {
                parts.metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, "spool isn't writable");
            }
        }
        if n % 4 == 1 {
            let ttl = i64::try_from(parts.cfg.pending_ttl.get().as_millis()).unwrap_or(i64::MAX);
            match parts
                .aliases
                .store()
                .run(move |s| Ok((s.expire_pending(now - ttl)?, s.purge_expired(now)?)))
                .await
            {
                Ok((expired, _)) if expired > 0 => {
                    info!(expired, "deleted pending aliases that never received mail");
                }
                Ok(_) => {}
                Err(e) => warn!(kind = kind::STATE_DB, error = %e, "housekeeping"),
            }
        }
    }
}
