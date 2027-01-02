//! A front end's process: it takes connections, ends their TLS, and hands each to the protocol.
//!
//! It keeps nothing that outlives a connection (ARC.17).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hopmail_core::telemetry::kind;
use hopmail_core::tls::{LOOK, REMIND};
use hopmail_imap::Imap;
use hopmail_jmap::Jmap;
use hopmail_lmtp::Lmtp;
use hopmail_model::{Client, Delivery, EdgeChecks, Parsers, SignIn};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::config::{Peer, PeerRole};
use crate::metrics;
use crate::role::{FrontSettings, Role};
use crate::tls::{Accepted, PeerCertificate, Tls, is_post_quantum};
use crate::wire::Stream;

/// How long a client may leave what it was sent unacknowledged, so that one that vanished doesn't
/// hold its place, or one of its account's sessions, for as long as a protocol lets it be quiet.
/// It's what IMAP allows for taking an answer, so a slow client isn't cut off any sooner.
const GONE: Duration = Duration::from_mins(5);
/// How long nothing may come before its system is asked whether it's still there. A living one
/// answers without the client, which may go on saying nothing. Rarely, since it wakes a phone.
const ASK: Duration = Duration::from_mins(4);
/// How often it's asked again, until it's [`GONE`].
const ASK_AGAIN: Duration = Duration::from_secs(30);

/// Has the kernel end the connection once its other side is gone.
fn notice_when_gone(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    use rustix::net::sockopt;
    sockopt::set_tcp_keepidle(stream, ASK)?;
    sockopt::set_tcp_keepintvl(stream, ASK_AGAIN)?;
    // It counts for the questions too, instead of how many there were.
    let gone = u32::try_from(GONE.as_millis()).unwrap_or(u32::MAX);
    sockopt::set_tcp_user_timeout(stream, gone)?;
    sockopt::set_socket_keepalive(stream, true)?;
    Ok(())
}

/// A connection inside TLS, as a protocol gets it.
pub struct Connection {
    /// What the client says and hears.
    pub stream: Box<dyn Stream>,
    /// Who it is, by its certificate. Only LMTP has any.
    pub peer: Option<KnownPeer>,
    /// Turns true when the server stops: finish politely.
    pub stop: watch::Receiver<bool>,
}

/// A peer whose certificate names it, and which the config knows by that name (INB.20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownPeer {
    /// Its name and what it may do.
    pub peer: Peer,
    /// Every name in its certificate.
    pub names: Vec<String>,
}

/// What a protocol is made from. Each takes what it needs; the store refuses it the rest.
#[derive(Clone)]
pub struct Parts {
    /// What the front end was told.
    pub settings: FrontSettings,
    /// The largest message taken.
    pub max_message: u64,
    /// The store, for a protocol people sign in to.
    pub sign_in: Arc<dyn SignIn>,
    /// The store, for LMTP.
    pub delivery: Arc<dyn Delivery>,
    /// The store, for LMTP.
    pub edge_checks: Arc<dyn EdgeChecks>,
    /// Parsers, each in its own process.
    pub parsers: Arc<dyn Parsers>,
}

/// A protocol.
#[async_trait]
pub trait Protocol: Send + Sync + 'static {
    /// Serves one connection until it's over.
    async fn serve(&self, connection: Connection);
}

/// The protocol of `role`. A crate that's built takes its line here.
pub fn protocol(role: Role, parts: &Parts) -> Option<Arc<dyn Protocol>> {
    Some(match role {
        Role::Store | Role::Parse => return None,
        Role::Lmtp => Arc::new(lmtp(parts)),
        Role::Imap => Arc::new(imap(parts)),
        Role::Jmap => Arc::new(jmap(parts)),
    })
}

fn lmtp(parts: &Parts) -> Lmtp {
    let told = &parts.settings;
    let peers = told.peers.iter().map(|peer| hopmail_lmtp::Peer {
        name: peer.name.clone(),
        role: match peer.role {
            PeerRole::Edge => hopmail_lmtp::Role::Edge,
            PeerRole::Drain => hopmail_lmtp::Role::Drain,
            PeerRole::Mta => hopmail_lmtp::Role::Mta,
        },
    });
    let hostname = told.hostname.as_str();
    let mut settings = hopmail_lmtp::Settings::new(hostname, peers.collect(), parts.max_message);
    settings.domains.clone_from(&told.domains);
    let (delivery, checks) = (parts.delivery.clone(), parts.edge_checks.clone());
    Lmtp::new(settings, delivery, checks, parts.parsers.clone())
}

fn imap(parts: &Parts) -> Imap {
    let hostname = parts.settings.hostname.as_str();
    let settings = hopmail_imap::Settings::new(hostname, parts.max_message);
    Imap::new(settings, parts.sign_in.clone(), parts.parsers.clone())
}

fn jmap(parts: &Parts) -> Jmap {
    // What clients are told to go on with. They find the server at the port of `https`, whichever
    // one it's listening on behind that.
    let origin = format!("https://{}", parts.settings.hostname);
    let limits = hopmail_jmap::Limits::new(parts.max_message);
    Jmap::new(origin, limits, parts.sign_in.clone(), parts.parsers.clone())
}

#[async_trait]
impl Protocol for Lmtp {
    async fn serve(&self, connection: Connection) {
        // One without a name that's known doesn't get this far.
        let names = connection.peer.map_or_else(Vec::new, |peer| peer.names);
        Self::serve(self, connection.stream, &names, connection.stop).await;
    }
}

#[async_trait]
impl Protocol for Imap {
    async fn serve(&self, connection: Connection) {
        // The address may be a proxy's, which is everybody's: so it's no client's until proxies can
        // be listed (PWD.15, NET.7).
        let client = Client::at(None);
        Self::serve(self, connection.stream, &client, connection.stop).await;
    }
}

#[async_trait]
impl Protocol for Jmap {
    async fn serve(&self, connection: Connection) {
        Self::serve(self, connection.stream, connection.stop).await;
    }
}

/// Where connections come from: a listener, or pipes in a test.
#[async_trait]
pub trait Accept: Send {
    /// What a connection is.
    type Stream: Stream;
    /// The next one.
    async fn next(&mut self) -> std::io::Result<Self::Stream>;
}

#[async_trait]
impl Accept for TcpListener {
    type Stream = tokio::net::TcpStream;
    async fn next(&mut self) -> std::io::Result<Self::Stream> {
        let (stream, _): (_, SocketAddr) = self.accept().await?;
        stream.set_nodelay(true)?;
        notice_when_gone(&stream)?;
        Ok(stream)
    }
}

/// Takes connections until `stop`, then waits for those that are open.
pub async fn serve<A: Accept>(
    mut connections: A,
    tls: Arc<Tls>,
    settings: &FrontSettings,
    protocol: Arc<dyn Protocol>,
    mut stop: watch::Receiver<bool>,
) {
    let places = Arc::new(Semaphore::new(settings.max_connections as usize));
    let peers: Arc<[Peer]> = settings.peers.clone().into();
    let mut open = JoinSet::new();
    loop {
        // With every place taken, the next ones wait in the listener's queue.
        let next = async {
            let place = places.clone().acquire_owned().await;
            (place, connections.next().await)
        };
        let (place, stream) = tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => break,
            next = next => next,
        };
        while open.try_join_next().is_some() {}
        let (Ok(place), Ok(stream)) = (place, stream) else {
            // A client that left again, or no descriptors left: don't spin.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        metrics::with(|c| {
            c.accepted += 1;
            c.open += 1;
        });
        let (tls, peers, protocol) = (tls.clone(), peers.clone(), protocol.clone());
        let stop = stop.clone();
        open.spawn(async move {
            let _open = Open;
            let _place = place;
            one(stream, &tls, &peers, &*protocol, stop).await;
        });
    }
    drop(connections);
    while open.join_next().await.is_some() {}
}

struct Open;

impl Drop for Open {
    fn drop(&mut self) {
        metrics::with(|c| c.open = c.open.saturating_sub(1));
    }
}

fn refused(reason: &str) {
    metrics::with(|c| *c.refused.entry(reason.to_owned()).or_default() += 1);
}

async fn one<S: Stream>(
    stream: S,
    tls: &Tls,
    peers: &[Peer],
    protocol: &dyn Protocol,
    stop: watch::Receiver<bool>,
) {
    let Accepted {
        stream,
        peer,
        chain,
        group,
    } = match tls.accept(stream).await {
        Ok(accepted) => accepted,
        Err(e) => {
            refused("handshake");
            // Anyone can fail one, so it's no warning.
            tracing::debug!(error = %e, "TLS handshake failed");
            return;
        }
    };
    let hybrid = is_post_quantum(group);
    let label = if hybrid { "hybrid" } else { "classical" };
    metrics::with(|c| *c.tls.entry(label.to_owned()).or_default() += 1);
    let until = peer.as_ref().map(|p| p.until);
    let peer = match peer.map(|p| known(p, peers)).transpose() {
        Ok(peer) => peer,
        Err(names) => {
            refused("name");
            tracing::warn!(
                kind = kind::TLS,
                names = names.join(","),
                "a peer with a good certificate isn't in `server.lmtp.peer`"
            );
            return;
        }
    };
    if !hybrid
        && peer
            .as_ref()
            .is_some_and(|p| p.peer.role == PeerRole::Drain)
    {
        // Between our own parts there's nothing else (NET.2).
        refused("group");
        tracing::warn!(
            kind = kind::TLS,
            "the drain offered no post-quantum key exchange"
        );
        return;
    }
    let connection = Connection {
        stream: Box::new(stream),
        peer,
        stop,
    };
    let served = protocol.serve(connection);
    let Some(until) = until else {
        return served.await;
    };
    // A connection ends with the certificate it was opened with, or the trust in it (CRT.7).
    let left = until.saturating_sub(now());
    let left = Duration::from_secs(left.try_into().unwrap_or_default());
    let over = tokio::select! {
        () = served => return,
        () = tokio::time::sleep(left) => "expired",
        () = tls.distrusted(&chain) => "is from no CA in `server.service_ca` any more",
    };
    tracing::info!("a connection was ended: the peer's certificate {over}");
}

/// The one peer a certificate names, or its names if it's none of them, or more than one.
fn known(certificate: PeerCertificate, peers: &[Peer]) -> Result<KnownPeer, Vec<String>> {
    let names = certificate.names;
    let mut named = peers.iter().filter(|p| names.contains(&p.name));
    match (named.next(), named.next()) {
        (Some(peer), None) => Ok(KnownPeer {
            peer: peer.clone(),
            names,
        }),
        _ => Err(names),
    }
}

fn now() -> i64 {
    hopmail_model::Time::now().0 / 1000
}

/// Takes over certificates and trust that have changed, now and then and when told to, and says
/// when one expires soon.
pub async fn watch_files(tls: Arc<Tls>, reload: Arc<tokio::sync::Notify>) {
    let mut look = tokio::time::interval(LOOK);
    let mut reminded = None;
    loop {
        tokio::select! {
            _ = look.tick() => {}
            () = reload.notified() => {}
        }
        // Reading files blocks, if briefly.
        let looked = tls.clone();
        let expiry = tokio::task::spawn_blocking(move || {
            looked.reload();
            looked.expiry(now())
        });
        let Ok((first, soon)) = expiry.await else {
            continue;
        };
        metrics::with(|c| c.certificate_expires = Some(first));
        if soon.is_empty() {
            reminded = None;
            continue;
        }
        if reminded.is_some_and(|at: tokio::time::Instant| at.elapsed() < REMIND) {
            continue;
        }
        reminded = Some(tokio::time::Instant::now());
        for (file, until) in soon {
            let days = (until - now()).div_euclid(86_400);
            tracing::error!(
                kind = kind::CERTIFICATE,
                file = %file.display(),
                days,
                "a certificate {}", if days < 0 { "has expired" } else { "expires soon" }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use hopmail_model::memory::{FakeParser, MemoryStore};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::sync::mpsc;

    use super::*;
    use crate::tls::Clients;
    use crate::tls::tests::{Ca, connect, open};

    struct Pipes(mpsc::Receiver<DuplexStream>);

    #[async_trait]
    impl Accept for Pipes {
        type Stream = DuplexStream;
        async fn next(&mut self) -> std::io::Result<DuplexStream> {
            match self.0.recv().await {
                Some(pipe) => Ok(pipe),
                None => std::future::pending().await,
            }
        }
    }

    /// Says who the peer is, then waits for the server to stop.
    struct Whoami;

    #[async_trait]
    impl Protocol for Whoami {
        async fn serve(&self, mut connection: Connection) {
            let name = match &connection.peer {
                Some(known) => format!("{} {:?}\n", known.peer.name, known.peer.role),
                None => "nobody\n".to_owned(),
            };
            let _ = connection.stream.write_all(name.as_bytes()).await;
            let _ = connection.stream.flush().await;
            let _ = connection.stop.wait_for(|stop| *stop).await;
            let _ = connection.stream.write_all(b"bye\n").await;
            let _ = connection.stream.shutdown().await;
        }
    }

    struct Server {
        pipes: mpsc::Sender<DuplexStream>,
        stop: watch::Sender<bool>,
        done: tokio::task::JoinHandle<()>,
        ca: Ca,
        service: Ca,
        tls: Arc<Tls>,
        dir: TempDir,
    }

    fn peer(name: &str, role: PeerRole) -> Peer {
        let name = name.to_owned();
        Peer { name, role }
    }

    fn server(protocol: Arc<dyn Protocol>, max_connections: u32) -> Server {
        let (ca, service, dir) = (Ca::new(), Ca::new(), TempDir::new().unwrap());
        let bundle = dir.path().join("service.pem");
        std::fs::write(&bundle, &service.pem).unwrap();
        let settings = FrontSettings {
            hostname: "mail.example.org".into(),
            domains: vec!["example.org".into()],
            tls: ca.write(&dir, &["mail.example.org"], (-1, 90)),
            clients: Clients::WithCertificate { ca: bundle },
            peers: vec![
                peer("drain.example.org", PeerRole::Drain),
                peer("mta.example.org", PeerRole::Mta),
            ],
            max_connections,
        };
        let tls = Arc::new(Tls::new(&settings.tls, settings.clients.clone()).unwrap());
        let (pipes, taken) = mpsc::channel(10);
        let (stop, stopped) = watch::channel(false);
        let used = tls.clone();
        let done = tokio::spawn(async move {
            serve(Pipes(taken), used, &settings, protocol, stopped).await;
        });
        Server {
            pipes,
            stop,
            done,
            ca,
            service,
            tls,
            dir,
        }
    }

    impl Server {
        async fn pipe(&self) -> DuplexStream {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            self.pipes.send(theirs).await.unwrap();
            ours
        }

        /// What someone with a certificate for `name` from the service CA is told first.
        async fn as_peer(&self, name: &str) -> String {
            self.told(self.ca.client(Some((&self.service, name)))).await
        }

        /// What this client is told first.
        async fn told(&self, client: rustls::ClientConfig) -> String {
            let mut heard = [0; 100];
            let Ok(mut stream) = connect(client, self.pipe().await).await else {
                return String::new();
            };
            let n = stream.read(&mut heard).await.unwrap_or(0);
            String::from_utf8_lossy(&heard[..n]).into_owned()
        }
    }

    #[tokio::test]
    async fn the_kernel_is_told_to_notice_a_client_that_vanished() {
        use rustix::net::sockopt;
        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (client, taken) = tokio::join!(tokio::net::TcpStream::connect(at), listener.next());
        let (_client, taken) = (client.unwrap(), taken.unwrap());
        assert!(sockopt::socket_keepalive(&taken).unwrap());
        assert_eq!(sockopt::tcp_keepidle(&taken).unwrap(), ASK);
        assert_eq!(sockopt::tcp_keepintvl(&taken).unwrap(), ASK_AGAIN);
        let gone = sockopt::tcp_user_timeout(&taken).unwrap();
        assert_eq!(u128::from(gone), GONE.as_millis());
    }

    /// INB.20, NET.4.
    #[tokio::test]
    async fn a_peer_is_known_by_the_name_in_its_certificate() {
        let server = server(Arc::new(Whoami), 10);
        assert_eq!(
            server.as_peer("Drain.example.org").await,
            "drain.example.org Drain\n"
        );
        assert_eq!(
            server.as_peer("mta.example.org").await,
            "mta.example.org Mta\n"
        );
        for stranger in ["web.example.org", "example.org", "*.example.org"] {
            assert_eq!(server.as_peer(stranger).await, "", "{stranger}");
        }
    }

    /// NET.2.
    #[tokio::test]
    async fn the_drain_has_to_be_post_quantum() {
        let server = server(Arc::new(Whoami), 10);
        let old = |name| server.ca.classical_client(Some((&server.service, name)));
        assert_eq!(server.told(old("drain.example.org")).await, "");
        // An MTA isn't ours to upgrade.
        let mta = server.told(old("mta.example.org")).await;
        assert_eq!(mta, "mta.example.org Mta\n");
    }

    /// Waits for the end of a connection that has just been told who it is, at most two days.
    async fn end(mut stream: impl tokio::io::AsyncRead + Unpin) -> Duration {
        stream.read_exact(&mut [0; 20]).await.unwrap();
        let began = tokio::time::Instant::now();
        let mut rest = Vec::new();
        let days = Duration::from_hours(48);
        let read = tokio::time::timeout(days, stream.read_to_end(&mut rest)).await;
        assert!(read.is_ok(), "it's still open");
        assert!(rest.is_empty(), "the protocol had no say in it");
        began.elapsed()
    }

    /// CRT.7.
    #[tokio::test(start_paused = true)]
    async fn a_connection_ends_when_its_certificate_expires() {
        let server = server(Arc::new(Whoami), 10);
        let client = server
            .ca
            .client_for((&server.service, "mta.example.org"), 1);
        let stream = connect(client, server.pipe().await).await.unwrap();
        let took = end(stream).await;
        let day = Duration::from_hours(24);
        assert!((Duration::from_hours(23)..=day).contains(&took), "{took:?}");
    }

    /// CRT.7.
    #[tokio::test(start_paused = true)]
    async fn a_connection_ends_when_its_ca_is_no_longer_trusted() {
        let server = server(Arc::new(Whoami), 10);
        let replace = |pem: String, seconds| {
            let bundle = server.dir.path().join("service.pem");
            std::fs::write(&bundle, pem).unwrap();
            let file = std::fs::File::options().write(true).open(&bundle).unwrap();
            let later = std::time::SystemTime::now() + Duration::from_secs(seconds);
            file.set_modified(later).unwrap();
            server.tls.reload();
        };
        let client = server.ca.client(Some((&server.service, "mta.example.org")));
        let stream = connect(client, server.pipe().await).await.unwrap();
        let ended = tokio::spawn(end(stream));
        tokio::time::sleep(Duration::from_secs(60)).await;
        // Another beside it changes nothing.
        replace(format!("{}{}", server.service.pem, server.ca.pem), 10);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!ended.is_finished());
        replace(server.ca.pem.clone(), 20);
        let took = ended.await.unwrap();
        assert!(took <= Duration::from_secs(121), "{took:?}");
    }

    #[test]
    fn a_certificate_with_two_roles_is_refused() {
        let peers = [
            peer("drain.example.org", PeerRole::Drain),
            peer("mta.example.org", PeerRole::Mta),
        ];
        let with = |names: &[&str]| {
            let names = names.iter().map(ToString::to_string).collect();
            known(PeerCertificate { names, until: 0 }, &peers)
        };
        assert!(with(&["drain.example.org", "other"]).is_ok());
        assert!(with(&["drain.example.org", "mta.example.org"]).is_err());
        assert!(with(&[]).is_err());
    }

    #[tokio::test]
    async fn stopping_lets_open_connections_finish() {
        let server = server(Arc::new(Whoami), 10);
        let client = server.ca.client(Some((&server.service, "mta.example.org")));
        let mut stream = connect(client, server.pipe().await).await.unwrap();
        let mut first = [0; 20];
        stream.read_exact(&mut first).await.unwrap();
        assert!(!server.done.is_finished());
        server.stop.send_replace(true);
        let mut rest = String::new();
        stream.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "bye\n");
        server.done.await.unwrap();
    }

    #[tokio::test]
    async fn one_too_many_waits_for_a_place() {
        let server = server(Arc::new(Whoami), 1);
        let client = || server.ca.client(Some((&server.service, "mta.example.org")));
        let mut first = connect(client(), server.pipe().await).await.unwrap();
        first.read_exact(&mut [0; 20]).await.unwrap();
        let second = tokio::spawn(connect(client(), server.pipe().await));
        tokio::task::yield_now().await;
        assert!(!second.is_finished());
        server.stop.send_replace(true);
        assert!(second.await.unwrap().is_err(), "the server stopped first");
    }

    #[tokio::test]
    async fn each_role_speaks_its_protocol() {
        let store = Arc::new(MemoryStore::new(Arc::new(FakeParser)));
        let http = "GET /.well-known/jmap HTTP/1.1\r\nHost: x\r\n\r\n";
        let http2 = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
        for (role, asked, at, says) in [
            (Role::Lmtp, "", 0, "220 "),
            (Role::Imap, "", 0, "* OK "),
            (Role::Jmap, http, 0, "HTTP/1.1 401 "),
            // It begins with its settings. After a length, they're a frame of type 4.
            (Role::Jmap, http2, 3, "\x04"),
        ] {
            let parts = Parts {
                settings: FrontSettings {
                    hostname: String::new(),
                    domains: vec![],
                    tls: crate::config::CertFiles {
                        cert: "c".into(),
                        key: "k".into(),
                    },
                    clients: Clients::Anyone { alpn: vec![] },
                    peers: vec![peer("mta.example.org", PeerRole::Mta)],
                    max_connections: 1,
                },
                max_message: 1,
                sign_in: store.clone(),
                delivery: store.clone(),
                edge_checks: store.clone(),
                parsers: Arc::new(FakeParser),
            };
            let server = server(protocol(role, &parts).unwrap(), 10);
            let client = server.ca.client(Some((&server.service, "mta.example.org")));
            let mut stream = open(client, server.pipe().await).await.unwrap();
            stream.write_all(asked.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            let mut heard = [0; 100];
            let n = stream.read(&mut heard).await.unwrap();
            let heard = &heard[at..n];
            assert!(
                heard.starts_with(says.as_bytes()),
                "{role}: {}",
                heard.escape_ascii()
            );
        }
    }
}
