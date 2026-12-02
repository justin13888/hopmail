//! Starting the queue: everything `hopmail queue` runs, wired together.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hopmail_core::config::{Mode, QueueConfig, Transport};
use hopmail_core::hash::HashKey;
use hopmail_core::seal::Recipients;
use hopmail_core::telemetry::kind;
use prometheus_client::registry::Registry;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::aliases::Aliases;
use crate::limits::{Limiter, check_networks};
use crate::metrics::QueueMetrics;
use crate::model::now_ms;
use crate::smtp::{Context, Forward};
use crate::spool::Spool;
use crate::store::Store;

/// Reads `data_dir/hash.key`, creating it (mode 0600) on first start.
pub fn load_hash_key(data_dir: &Path) -> Result<HashKey, String> {
    let path = data_dir.join("hash.key");
    match std::fs::read_to_string(&path) {
        Ok(s) => HashKey::from_hex(&s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = HashKey::generate();
            write_private(&path, key.to_hex().as_bytes())
                .map_err(|e| format!("writing {}: {e}", path.display()))?;
            info!(path = %path.display(), "created the address hash key");
            Ok(key)
        }
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

/// Writes a file only its owner can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// What the queue's parts need from outside: how to check mail authentication. The real thing is
/// [`crate::auth::Dns`]; tests pass [`crate::auth::Offline`].
pub struct Deps {
    /// SPF/DKIM/DMARC/ARC.
    pub verify: Arc<dyn crate::auth::Verify>,
}

/// The pieces of a running queue, for the API and tests.
#[derive(Clone, Debug)]
pub struct Parts {
    /// Config.
    pub cfg: Arc<QueueConfig>,
    /// Spool.
    pub spool: Spool,
    /// Aliases.
    pub aliases: Aliases,
    /// Metrics.
    pub metrics: QueueMetrics,
    /// Keys notes and messages are sealed to.
    pub seal: Recipients,
}

/// Opens state and builds the parts. Fails on anything misconfigured, before listening.
pub fn open(cfg: &QueueConfig, registry: &mut Registry) -> Result<Parts, String> {
    if let Some(pp) = &cfg.proxy_protocol {
        check_networks(&pp.trusted).map_err(|e| format!("queue.proxy_protocol.trusted: {e}"))?;
    }
    if let Some(t) = &cfg.tls {
        check_networks(&t.exempt).map_err(|e| format!("queue.tls.exempt: {e}"))?;
    }
    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| format!("creating {}: {e}", cfg.data_dir.display()))?;
    let seal = if cfg.seal.none {
        warn!("queue.seal.none is set: messages are stored as plaintext");
        Recipients::none()
    } else {
        Recipients::load(&cfg.seal.recipients).map_err(|e| format!("queue.seal.recipients: {e}"))?
    };
    let store = Store::open(&cfg.data_dir.join("state.redb")).map_err(|e| e.to_string())?;
    let limits = Arc::new(cfg.limits.clone());
    let spool = Spool::open(&cfg.data_dir, store.clone(), limits).map_err(|e| e.to_string())?;
    let classes = cfg.classes.iter().map(|c| c.name.clone()).collect();
    let aliases = Aliases::new(store, cfg.domains.clone(), classes, seal.clone());
    let metrics = QueueMetrics::new(registry);
    Ok(Parts {
        cfg: Arc::new(cfg.clone()),
        spool,
        aliases,
        metrics,
        seal,
    })
}

/// Runs the queue until SIGTERM/SIGINT (or `shutdown` turns true).
pub async fn run(
    parts: Parts,
    deps: Deps,
    registry: Registry,
    ops: Option<std::net::SocketAddr>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let cfg = Arc::clone(&parts.cfg);
    let hash = load_hash_key(&cfg.data_dir)?;
    let tls = if let Some(t) = &cfg.tls {
        let cert = hopmail_core::tls::ReloadingCert::new(&t.cert, &t.key)
            .map_err(|e| format!("queue.tls: {e}"))?;
        cert.watch(Duration::from_secs(60));
        Some(hopmail_core::tls::smtp_server_config(cert).map_err(|e| e.to_string())?)
    } else {
        warn!("queue.tls is unset: STARTTLS isn't offered and mail arrives in the clear");
        None
    };
    let push_client = match &cfg.push {
        Some(p) => Some(crate::push::PushClient::new(
            hopmail_core::tls::mtls_http_client(&p.ca, &p.cert, &p.key, p.timeout.get() * 2)
                .map_err(|e| format!("queue.push: {e}"))?,
            &p.url,
        )),
        None => None,
    };
    let forward: Option<Arc<dyn Forward>> = match (cfg.mode, &push_client, &cfg.push) {
        (Mode::Proxy | Mode::ProxyThenQueue, Some(c), Some(p)) => {
            Some(Arc::new(crate::push::Proxy {
                client: c.clone(),
                timeout: p.timeout.get(),
            }))
        }
        _ => None,
    };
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
        forward,
    });

    let mut tasks = tokio::task::JoinSet::new();
    let smtp = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("SMTP listener {}: {e}", cfg.listen))?;
    info!(addr = %cfg.listen, hostname = %cfg.hostname, mode = ?cfg.mode, "SMTP listening");
    {
        let (ctx, stop) = (Arc::clone(&ctx), shutdown.clone());
        tasks.spawn(async move {
            crate::smtp::serve(ctx, smtp, stop).await;
            Ok(())
        });
    }
    if let Some(d) = &cfg.drain_api {
        let tls = hopmail_core::http::TlsFiles {
            cert: d.cert.clone(),
            key: d.key.clone(),
            client_ca: Some(d.client_ca.clone()),
        };
        let (spool, metrics, ttl, stop, listen) = (
            parts.spool.clone(),
            parts.metrics.clone(),
            d.lease_ttl.get(),
            shutdown.clone(),
            d.listen,
        );
        tasks.spawn(async move {
            hopmail_core::http::serve(
                "drain-api",
                hopmail_core::http::Listen::Addr(listen),
                Some(tls),
                || crate::drain_api::service(spool.clone(), metrics.clone(), ttl),
                stop,
            )
            .await
        });
    }
    if cfg.transport == Transport::Push
        && let (Some(c), Some(p)) = (push_client, &cfg.push)
    {
        let (spool, metrics, every, stop) = (
            parts.spool.clone(),
            parts.metrics.clone(),
            p.retry_interval.get(),
            shutdown.clone(),
        );
        tasks.spawn(async move {
            crate::push::run(spool, c, every, metrics, stop).await;
            Ok(())
        });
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
        // 452, and an unready pod leaves its Service, which would also cut off the drain API,
        // the one thing that empties a full queue.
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
                error!(error = %e, "a queue component failed; shutting down");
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
    info!("queue stopped");
    first_err.map_or(Ok(()), Err)
}

/// Periodic upkeep: gauges, the age alert, pending-alias expiry, session purge, and a spool
/// write probe for readiness.
async fn housekeeping(parts: Parts, healthy: Arc<AtomicBool>, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    let mut n: u64 = 0;
    let mut last_age_alert = 0i64;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        n += 1;
        let now = now_ms();
        match parts.spool.usage_with_oldest().await {
            Ok(u) => {
                parts.metrics.observe_usage(&u, now);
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
