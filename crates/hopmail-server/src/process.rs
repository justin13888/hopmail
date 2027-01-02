//! What a process of each role does, from its first message to its end.

use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use hopmail_core::config::TelemetryConfig;
use hopmail_core::telemetry::kind;
use hopmail_model::{Parsers, Store, VolumeStatus};
use hopmail_store::VolumeStore;
use tokio::signal::unix::SignalKind;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinSet;

use crate::channel::{self, Channel, Down, Stdin, Up};
use crate::front::{self, Parts};
use crate::metrics;
use crate::parsers::{self, Processes, Source};
use crate::role::{FrontSettings, Own, Role, Settings, StoreSettings};
use crate::sandbox::{Enforced, Sandbox};
use crate::store::{self, Link, Restores, StoreClient, max_frame};
use crate::tls::Tls;
use crate::wire::Stream;

/// How often a process says what it has counted.
const REPORT: Duration = Duration::from_secs(5);
/// What a thread may use to read something nested. Only what's used is taken.
const STACK: usize = 8 << 20;

/// Said by a store whose volume isn't ready (KEY.5).
pub const NOT_READY: &str = "the volume isn't ready: make it with `hopmail-server init`, which \
     ends with typing the recovery key back (KEY.5)";

/// Runs this process as `role`, with its stdin as the channel to the supervisor. Nothing is read
/// but the settings before the sandbox is in force (ARC.14).
pub fn main(role: Role) -> Result<(), String> {
    let stdin = Stdin::take()
        .map_err(|_| "only hopmail-server itself starts this: see `hopmail-server run`")?;
    let (settings, listener) = stdin.settings().map_err(|e| format!("no settings: {e}"))?;
    if let Own::Store(store) = &settings.own
        && store.first_start
    {
        // A sandbox only lets through to what's there.
        for directory in [Some(store.volume.as_path()), store.root_key.parent()] {
            let Some(directory) = directory else { continue };
            hopmail_core::cli::create_private_dir(directory)
                .map_err(|e| format!("creating {}: {e}", directory.display()))?;
        }
    }
    let enforced = Sandbox::new(&settings).apply()?;
    let threads = match settings.own {
        // One reads, one watches whether anybody still wants to know.
        Own::Parse => 2,
        _ => std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 16)),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .thread_stack_size(STACK)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let ran = runtime.block_on(async {
        let (log, none) = (settings.log(), TelemetryConfig::default());
        let _guard =
            hopmail_core::telemetry::init(&log, &none, settings.verbosity, "hopmail-server")?;
        if enforced == Enforced::Partly {
            tracing::warn!(
                kind = kind::SANDBOX,
                %role,
                "this kernel's Landlock is older than Linux 6.12 and confines less"
            );
        }
        for signal in [
            SignalKind::terminate(),
            SignalKind::interrupt(),
            SignalKind::hangup(),
        ] {
            // Taken for good, even once dropped. A service manager may signal every process at once,
            // but the supervisor says when each one stops.
            let taken = tokio::signal::unix::signal(signal);
            drop(taken.map_err(|e| e.to_string())?);
        }
        let channel = stdin.channel().map_err(|e| e.to_string())?;
        run(role, *settings, listener, channel).await
    });
    // A parser that hangs isn't waited for.
    runtime.shutdown_background();
    ran
}

/// Does what `role` does until the supervisor says stop, or is gone. The supervisor logs an error,
/// and starts the role again.
pub async fn run(
    role: Role,
    settings: Settings,
    listener: Option<OwnedFd>,
    channel: Channel,
) -> Result<(), String> {
    let opened = Arc::new(OnceLock::new());
    let (keep, restores) = (opened.clone(), Restoring::default());
    let keep_too = restores.clone();
    let open = |settings: StoreSettings, parsers| async move {
        let store = if settings.first_start {
            let store = Arc::new(taken(&settings, parsers).await?);
            let _ = keep_too.set(store.clone() as Arc<dyn Restores>);
            store
        } else {
            Arc::new(crate::backend::store(&settings, parsers).await?)
        };
        let _ = keep.set(store.clone());
        Ok(store as Arc<dyn Store>)
    };
    let close = async {
        match opened.get() {
            Some(store) => store.close().await,
            None => Ok(()),
        }
    };
    run_restoring(role, settings, listener, channel, open, &restores, close).await
}

/// Takes the volume for a store that only makes it, or restores it, with a person. Nothing that's on
/// it is opened before they say so.
async fn taken(settings: &StoreSettings, parsers: Arc<dyn Parsers>) -> Result<VolumeStore, String> {
    let settings = hopmail_store::Settings::new(&settings.volume, &settings.root_key);
    let taken = VolumeStore::take(settings, parsers).await;
    taken.map_err(|e| e.to_string())
}

/// [`run`], with a store that `open` opens, and `close` closes once nobody uses it any more.
#[cfg(test)]
pub(crate) async fn run_with<O: Future<Output = Opened>>(
    role: Role,
    settings: Settings,
    listener: Option<OwnedFd>,
    channel: Channel,
    open: impl FnOnce(StoreSettings, Arc<dyn Parsers>) -> O,
    close: impl Future<Output = hopmail_model::Result<()>>,
) -> Result<(), String> {
    let none = Restoring::default();
    run_restoring(role, settings, listener, channel, open, &none, close).await
}

/// The same, with a store that may restore a backup: `open` sets `restores` if so.
async fn run_restoring<O: Future<Output = Opened>>(
    role: Role,
    settings: Settings,
    listener: Option<OwnedFd>,
    channel: Channel,
    open: impl FnOnce(StoreSettings, Arc<dyn Parsers>) -> O,
    restores: &Restoring,
    close: impl Future<Output = hopmail_model::Result<()>>,
) -> Result<(), String> {
    let channel = Arc::new(channel);
    // In a set, so that it ends with this future, however that ends.
    let mut reporting = JoinSet::new();
    reporting.spawn(report(channel.clone()));
    let max = settings.max_message;
    let done = match settings.own {
        Own::Store(own) => run_store(own, max, &channel, open, restores).await,
        Own::Parse => run_parse(max, &channel).await,
        Own::Front(own) => match listener {
            Some(listener) => run_front(role, own, max, listener, &channel).await,
            None => Err("no listener".to_owned()),
        },
    };
    reporting.shutdown().await;
    // Before the last count is sent, so that it's in there.
    if let Err(error) = close.await {
        // Like a crash, that's safe.
        tracing::error!(kind = kind::STATE_DB, %error, "closing the volume: the next start repairs it");
    }
    let _ = channel.send(&Up::Counted(metrics::take()), None).await;
    if let Err(e) = &done {
        let _ = channel.send(&Up::Failed(e.clone()), None).await;
    }
    done
}

async fn report(channel: Arc<Channel>) {
    let mut before = metrics::Counts::default();
    loop {
        tokio::time::sleep(REPORT).await;
        let counts = metrics::take();
        if counts != before {
            if channel
                .send(&Up::Counted(counts.clone()), None)
                .await
                .is_err()
            {
                return;
            }
            before = metrics::Counts {
                open: counts.open,
                certificate_expires: counts.certificate_expires,
                ..metrics::Counts::default()
            };
        }
    }
}

/// Tells the supervisor something it has to know.
async fn tell(channel: &Channel, up: Up) -> Result<(), String> {
    let sent = channel.send(&up, None).await;
    sent.map_err(|e| format!("the supervisor is gone: {e}"))
}

/// Parsers from the supervisor, the only one that starts processes.
struct Supervised {
    channel: Arc<Channel>,
    /// Whoever waits for one. Any that comes will do for the first.
    waiting: Mutex<VecDeque<oneshot::Sender<OwnedFd>>>,
}

impl Supervised {
    fn new(channel: Arc<Channel>) -> Arc<Self> {
        let waiting = Mutex::default();
        Arc::new(Self { channel, waiting })
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, VecDeque<oneshot::Sender<OwnedFd>>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn arrived(&self, mut parser: OwnedFd) {
        let mut waiting = self.waiting();
        while let Some(next) = waiting.pop_front() {
            match next.send(parser) {
                Ok(()) => return,
                // Gone since. Dropping a parser nobody wants ends it.
                Err(back) => parser = back,
            }
        }
    }
}

#[async_trait]
impl Source for Supervised {
    async fn start(&self) -> io::Result<Box<dyn Stream>> {
        let (tell, parser) = oneshot::channel();
        self.waiting().push_back(tell);
        self.channel.send(&Up::NeedParser, None).await?;
        let parser = parser.await.map_err(io::Error::other)?;
        Ok(Box::new(channel::stream(parser)?))
    }
}

type Opened = Result<Arc<dyn Store>, String>;
/// What restores a backup, once the store is open, if it's one that does.
type Restoring = Arc<OnceLock<Arc<dyn Restores>>>;

async fn run_store<O: Future<Output = Opened>>(
    settings: StoreSettings,
    max_message: u64,
    channel: &Arc<Channel>,
    open: impl FnOnce(StoreSettings, Arc<dyn Parsers>) -> O,
    restores: &Restoring,
) -> Result<(), String> {
    let source = Supervised::new(channel.clone());
    let parsers = Arc::new(Processes::new(source.clone(), max_message));
    let (opened, store) = watch::channel::<Option<Arc<dyn Store>>>(None);
    // On its own, since it may need parsers, which come through the loop below.
    let opening = async {
        let first_start = settings.first_start;
        let store = match open(settings, parsers).await {
            Ok(store) => store,
            Err(e) => return tell(channel, Up::Refuse(e)).await,
        };
        if !first_start {
            match store.volume().await {
                Ok(VolumeStatus::Ready) => {}
                Ok(_) => return tell(channel, Up::Refuse(NOT_READY.to_owned())).await,
                Err(e) => return tell(channel, Up::Refuse(format!("the volume: {e}"))).await,
            }
        }
        opened.send_replace(Some(store));
        tell(channel, Up::Ready).await
    };
    let mut peers = JoinSet::new();
    let serving = async {
        loop {
            while peers.try_join_next().is_some() {}
            match next(channel).await? {
                None | Some((Down::Stop, _)) => return Ok(()),
                Some((Down::Peer(access), Some(peer))) => {
                    let (mut store, restores) = (store.clone(), restores.clone());
                    peers.spawn(async move {
                        // It was made by the supervisor, or is an administrator's command.
                        let store = match store.wait_for(Option::is_some).await {
                            Ok(store) => store.clone(),
                            Err(_) => None,
                        };
                        let (Some(store), Ok(peer)) = (store, channel::stream(peer)) else {
                            return;
                        };
                        let max = max_frame(max_message);
                        // Known by now: it's the store that was opened.
                        let restores = restores.get().cloned();
                        let served = store::serve_restores(peer, store, restores, access, max);
                        if let Err(e) = served.await {
                            tracing::debug!(error = %e, "a connection to the store was dropped");
                        }
                    });
                }
                Some((Down::Parser, Some(parser))) => source.arrived(parser),
                Some(_) => {}
            }
        }
    };
    tokio::pin!(serving);
    tokio::select! {
        served = &mut serving => return served,
        opened = opening => opened?,
    }
    serving.await
}

async fn next(channel: &Channel) -> Result<Option<(Down, Option<OwnedFd>)>, String> {
    channel.receive().await.map_err(|e| e.to_string())
}

async fn run_parse(max_message: u64, channel: &Arc<Channel>) -> Result<(), String> {
    tell(channel, Up::Ready).await?;
    loop {
        match next(channel).await? {
            None | Some((Down::Stop, _)) => return Ok(()),
            Some((Down::Read, Some(reader))) => {
                let reader = channel::stream(reader).map_err(|e| e.to_string())?;
                // For one account, and then never again.
                let parser = crate::backend::parser();
                let reading = parsers::serve(reader, parser, max_message);
                // Whoever it reads for may keep it a while, but it's told to stop only once nobody
                // needs it.
                return tokio::select! {
                    read = reading => read.map_err(|e| e.to_string()),
                    told = next(channel) => told.map(drop),
                };
            }
            Some(_) => {}
        }
    }
}

async fn run_front(
    role: Role,
    settings: FrontSettings,
    max_message: u64,
    listener: OwnedFd,
    channel: &Arc<Channel>,
) -> Result<(), String> {
    let source = Supervised::new(channel.clone());
    let link = Link::default();
    let store = Arc::new(StoreClient::new(link.clone()));
    let parts = Parts {
        settings,
        max_message,
        sign_in: store.clone(),
        delivery: store.clone(),
        edge_checks: store,
        parsers: Arc::new(Processes::new(source.clone(), max_message)),
    };
    let protocol = front::protocol(role, &parts).ok_or("not a front end")?;
    let settings = &parts.settings;
    let tls = Tls::new(&settings.tls, settings.clients.clone());
    let tls = Arc::new(tls.map_err(|e| format!("TLS: {e}"))?);
    let listener = std::net::TcpListener::from(listener);
    let listener = listener
        .set_nonblocking(true)
        .and_then(|()| tokio::net::TcpListener::from_std(listener))
        .map_err(|e| format!("the listener: {e}"))?;
    let reload = Arc::new(Notify::new());
    let watching = tokio::spawn(front::watch_files(tls.clone(), reload.clone()));
    let (stop, stopped) = watch::channel(false);
    tell(channel, Up::Ready).await?;

    let messages = async {
        loop {
            match next(channel).await? {
                None => return Ok::<(), String>(()),
                // Messages go on: a parser may still be needed to finish.
                Some((Down::Stop, _)) => {
                    stop.send_replace(true);
                }
                Some((Down::Reload, _)) => reload.notify_one(),
                Some((Down::Parser, Some(parser))) => source.arrived(parser),
                Some((Down::Store, Some(stream))) => {
                    let link = link.clone();
                    // It waits until the store is open.
                    tokio::spawn(async move {
                        let linked = match channel::stream(stream) {
                            Ok(stream) => link.connect(stream, max_frame(max_message)).await,
                            Err(e) => Err(e.into()),
                        };
                        if let Err(e) = linked {
                            tracing::info!(error = %e, "no connection to the store");
                        }
                    });
                }
                Some(_) => {}
            }
        }
    };
    let done = tokio::select! {
        () = front::serve(listener, tls, settings, protocol, stopped) => Ok(()),
        gone = messages => gone,
    };
    watching.abort();
    done
}

#[cfg(test)]
mod tests {
    use hopmail_core::config::LogFormat;

    use super::*;
    use crate::supervisor::tests::in_memory;

    #[tokio::test]
    async fn the_supervisor_hears_that_the_volume_was_not_closed() {
        let _guard = metrics::tests::log();
        let (ours, theirs) = channel::pair().unwrap();
        let (ours, theirs) = (Channel::new(ours).unwrap(), Channel::new(theirs).unwrap());
        ours.send(&Down::Stop, None).await.unwrap();
        let settings = Settings {
            log_level: "info".into(),
            log_format: LogFormat::Json,
            verbosity: 0,
            max_message: 1 << 20,
            own: Own::Store(StoreSettings {
                volume: "v".into(),
                root_key: "k".into(),
                first_start: false,
            }),
        };
        let open = |settings, parsers| in_memory(settings, parsers, true);
        let close = async { Err(hopmail_model::Error::Unavailable) };
        let ran = run_with(Role::Store, settings, None, theirs, open, close).await;
        assert_eq!(ran, Ok(()));
        let mut closing = 0;
        while let Some((up, _)) = ours.receive::<Up>().await.unwrap() {
            if let Up::Counted(counts) = up {
                closing += counts.errors.get(kind::STATE_DB).copied().unwrap_or(0);
            }
        }
        assert_eq!(closing, 1);
    }
}
