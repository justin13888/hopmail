//! TLS as the front ends speak it: 1.3 only, one cipher suite, post-quantum key exchange first and
//! no early data (NET.1 to NET.3), with certificates and trust that reload (NET.5) and warn before
//! they expire (NET.6).

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, SystemTime};

use hopmail_core::telemetry::kind;
use hopmail_core::tls::{ReloadingCert, TlsError, Validity, load_certs, roots};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as crypto};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{NamedGroup, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer as _;

use crate::config::CertFiles;
use crate::wire::Stream;

/// How long a peer may take to shake hands.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Who connects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Clients {
    /// Anyone. No certificate is asked for (CRT.1).
    Anyone {
        /// The protocols a client may name, if it names any.
        alpn: Vec<String>,
    },
    /// Only those with a certificate from one of these CAs (NET.4).
    WithCertificate {
        /// PEM, one or more.
        ca: PathBuf,
    },
}

fn provider() -> Arc<CryptoProvider> {
    let groups: Vec<&'static dyn SupportedKxGroup> =
        vec![crypto::kx_group::X25519MLKEM768, crypto::kx_group::X25519];
    Arc::new(CryptoProvider {
        cipher_suites: vec![crypto::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: groups,
        ..crypto::default_provider()
    })
}

/// What new connections are made with, and how a peer's certificate is checked if they have one.
type Checked = (ServerConfig, Option<Arc<dyn ClientCertVerifier>>);

fn server_config(cert: Arc<ReloadingCert>, clients: &Clients) -> Result<Checked, TlsError> {
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let (mut config, verifier) = match clients {
        Clients::Anyone { alpn } => {
            let mut config = builder.with_no_client_auth().with_cert_resolver(cert);
            config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
            (config, None)
        }
        Clients::WithCertificate { ca } => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)?), provider)
                    .build()
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
            let mut config = builder
                .with_client_cert_verifier(verifier.clone())
                .with_cert_resolver(cert);
            // A resumed connection skips the certificate, which is checked every time (CRT.4).
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            (config, Some(verifier))
        }
    };
    config.max_early_data_size = 0;
    Ok((config, verifier))
}

/// TLS for one listener.
pub struct Tls {
    files: CertFiles,
    cert: Arc<ReloadingCert>,
    clients: Clients,
    current: RwLock<Current>,
    /// Told when the CA bundle has changed.
    changed: watch::Sender<()>,
}

struct Current {
    config: Arc<ServerConfig>,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    /// When the CA bundle was last changed.
    stamp: Option<SystemTime>,
}

/// A connection after its handshake.
pub struct Accepted<S> {
    /// The plaintext side.
    pub stream: TlsStream<S>,
    /// The peer's certificate, if one was asked for.
    pub peer: Option<PeerCertificate>,
    /// That certificate and those it came with, the leaf first. Empty if none was asked for.
    pub chain: Vec<CertificateDer<'static>>,
    /// How the key was exchanged.
    pub group: NamedGroup,
}

/// A certificate that was verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCertificate {
    /// Its DNS names, in lower case. Nothing else in it is a name (RFC 9525).
    pub names: Vec<String>,
    /// When it expires, in seconds since 1970.
    pub until: i64,
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl Tls {
    /// Loads the files, and fails if any can't be used.
    pub fn new(files: &CertFiles, clients: Clients) -> Result<Self, TlsError> {
        let cert = ReloadingCert::new(&files.cert, &files.key)?;
        let (config, verifier) = server_config(cert.clone(), &clients)?;
        let stamp = clients.ca().and_then(modified);
        Ok(Self {
            files: files.clone(),
            cert,
            clients,
            current: RwLock::new(Current {
                config: Arc::new(config),
                verifier,
                stamp,
            }),
            changed: watch::Sender::new(()),
        })
    }

    /// Takes over files that have changed. What can't be used is logged, and the last good one
    /// stays (CRT.5).
    pub fn reload(&self) {
        self.cert.reload_if_changed();
        let Some(ca) = self.clients.ca() else { return };
        let stamp = modified(ca);
        if self.current().stamp == stamp {
            return;
        }
        match server_config(self.cert.clone(), &self.clients) {
            Ok((config, verifier)) => {
                let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
                *current = Current {
                    config: Arc::new(config),
                    verifier,
                    stamp,
                };
                drop(current);
                self.changed.send_replace(());
                tracing::info!(ca = %ca.display(), "CA bundle reloaded");
            }
            Err(e) => {
                tracing::error!(kind = kind::TLS, error = %e, "CA bundle reload failed; keeping the old one");
            }
        }
    }

    fn current(&self) -> RwLockReadGuard<'_, Current> {
        self.current.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the CA bundle has changed and a peer with this chain would be refused (CRT.7).
    pub async fn distrusted(&self, chain: &[CertificateDer<'static>]) {
        let mut changed = self.changed.subscribe();
        // Once at the start too: it may have changed since the handshake.
        while self.trusts(chain) {
            if changed.changed().await.is_err() {
                return;
            }
        }
    }

    fn trusts(&self, chain: &[CertificateDer<'static>]) -> bool {
        let verifier = self.current().verifier.clone();
        match (verifier, chain.split_first()) {
            (Some(verifier), Some((leaf, others))) => verifier
                .verify_client_cert(leaf, others, UnixTime::now())
                .is_ok(),
            // Nobody was asked for one.
            (None, _) => true,
            (Some(_), None) => false,
        }
    }

    /// Shakes hands.
    pub async fn accept<S: Stream>(&self, stream: S) -> std::io::Result<Accepted<S>> {
        let acceptor = TlsAcceptor::from(self.current().config.clone());
        let stream = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)).await??;
        let (_, connection) = stream.get_ref();
        let chain = connection.peer_certificates().unwrap_or_default().to_vec();
        let peer = chain.first().map(peer_certificate).transpose()?;
        let group = connection
            .negotiated_key_exchange_group()
            .map_or(NamedGroup::X25519, SupportedKxGroup::name);
        Ok(Accepted {
            stream,
            peer,
            chain,
            group,
        })
    }

    /// When the first certificate in use expires, and every one that does soon, with its file.
    pub fn expiry(&self, now: i64) -> (i64, Vec<(PathBuf, i64)>) {
        let cert = self.files.cert.as_path();
        let mut all: Vec<_> = self
            .cert
            .chain()
            .iter()
            .map(|c| (cert, Validity::of(c)))
            .collect();
        if let Some(ca) = self.clients.ca() {
            let bundle = load_certs(ca).unwrap_or_default();
            all.extend(bundle.iter().map(|c| (ca, Validity::of(c))));
        }
        let mut first = i64::MAX;
        let mut soon = Vec::new();
        for (path, validity) in all {
            let Some(validity) = validity else { continue };
            first = first.min(validity.until);
            if validity.ends_soon(now) {
                soon.push((path.to_owned(), validity.until));
            }
        }
        (first, soon)
    }
}

impl Clients {
    fn ca(&self) -> Option<&Path> {
        match self {
            Self::Anyone { .. } => None,
            Self::WithCertificate { ca } => Some(ca),
        }
    }
}

/// Whether recording the traffic now and breaking it with a quantum computer later fails (CRY.3).
pub fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768
    )
}

fn peer_certificate(leaf: &CertificateDer<'_>) -> std::io::Result<PeerCertificate> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(leaf)
        .map_err(|_| std::io::Error::other("the peer's certificate can't be read"))?;
    let names = cert.subject_alternative_name().ok().flatten();
    let names = names.map(|names| &names.value.general_names);
    Ok(PeerCertificate {
        names: names
            .into_iter()
            .flatten()
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(name.to_ascii_lowercase()),
                _ => None,
            })
            .collect(),
        until: cert.validity().not_after.timestamp(),
    })
}

/// Checks that a CA bundle can be used.
pub fn check_bundle(ca: &Path) -> Result<(), TlsError> {
    roots(ca).map(|_| ())
}

/// Checks that a certificate and its key can be used.
pub fn check_pair(files: &CertFiles) -> Result<(), TlsError> {
    ReloadingCert::new(&files.cert, &files.key).map(|_| ())
}

/// Checks that a certificate can be used, and is for `hostname`.
pub fn check_certificate(files: &CertFiles, hostname: &str) -> Result<(), TlsError> {
    check_pair(files)?;
    let chain = load_certs(&files.cert)?;
    let general = |e: String| TlsError::Rustls(rustls::Error::General(e));
    // A host name that isn't one is reported as that.
    let Ok(name) = ServerName::try_from(hostname) else {
        return Ok(());
    };
    webpki::EndEntityCert::try_from(&chain[0])
        .and_then(|cert| cert.verify_is_valid_for_subject_name(&name))
        .map_err(|_| general(format!("the certificate isn't for {hostname}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair};
    use rustls::RootCertStore;
    use rustls::pki_types::PrivateKeyDer;
    use tempfile::TempDir;
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio_rustls::TlsConnector;

    use super::*;

    /// A CA that lives as long as the test.
    pub struct Ca {
        issuer: Issuer<'static, KeyPair>,
        pub pem: String,
        der: CertificateDer<'static>,
    }

    impl Ca {
        pub fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let key = KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            Self {
                pem: cert.pem(),
                der: cert.der().clone(),
                issuer: Issuer::new(params, key),
            }
        }

        /// A certificate for `names` that began and ends this many days from now, and its key.
        pub fn sign(&self, names: &[&str], days: (i64, i64)) -> (rcgen::Certificate, KeyPair) {
            let names: Vec<_> = names.iter().map(ToString::to_string).collect();
            let mut params = CertificateParams::new(names).unwrap();
            let now = OffsetDateTime::now_utc();
            params.not_before = now + time::Duration::days(days.0);
            params.not_after = now + time::Duration::days(days.1);
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let key = KeyPair::generate().unwrap();
            (params.signed_by(&key, &self.issuer).unwrap(), key)
        }

        /// Writes one for the server to use.
        pub fn write(&self, dir: &TempDir, names: &[&str], days: (i64, i64)) -> CertFiles {
            let (cert, key) = self.sign(names, days);
            let files = CertFiles {
                cert: dir.path().join("cert.pem"),
                key: dir.path().join("key.pem"),
            };
            std::fs::write(&files.cert, cert.pem()).unwrap();
            std::fs::write(&files.key, key.serialize_pem()).unwrap();
            files
        }

        /// A client that trusts this CA, with a certificate for `name` from `from`.
        pub fn client(&self, name: Option<(&Ca, &str)>) -> rustls::ClientConfig {
            let modern = CryptoProvider {
                kx_groups: provider().kx_groups.clone(),
                ..crypto::default_provider()
            };
            self.client_with(name, 90, modern)
        }

        /// Like [`client`](Self::client), for this many days from now.
        pub fn client_for(&self, name: (&Ca, &str), days: i64) -> rustls::ClientConfig {
            self.client_with(Some(name), days, crypto::default_provider())
        }

        /// Like [`client`](Self::client), without a post-quantum key exchange.
        pub fn classical_client(&self, name: Option<(&Ca, &str)>) -> rustls::ClientConfig {
            let old = CryptoProvider {
                kx_groups: vec![crypto::kx_group::X25519],
                ..crypto::default_provider()
            };
            self.client_with(name, 90, old)
        }

        fn client_with(
            &self,
            name: Option<(&Ca, &str)>,
            days: i64,
            provider: CryptoProvider,
        ) -> rustls::ClientConfig {
            let mut trusted = RootCertStore::empty();
            trusted.add(self.der.clone()).unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(trusted);
            match name {
                None => builder.with_no_client_auth(),
                Some((from, name)) => {
                    let (cert, key) = from.sign(&[name], (-1, days));
                    let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
                    let chain = vec![cert.der().clone()];
                    builder.with_client_auth_cert(chain, key).unwrap()
                }
            }
        }
    }

    /// Shakes hands as `client`, and says nothing yet.
    pub async fn open(
        client: rustls::ClientConfig,
        pipe: DuplexStream,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<DuplexStream>> {
        let name = ServerName::try_from("mail.example.org").unwrap();
        let connector = TlsConnector::from(Arc::new(client));
        connector.connect(name, pipe).await
    }

    /// The same, and says an `x`.
    pub async fn connect(
        client: rustls::ClientConfig,
        pipe: DuplexStream,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<DuplexStream>> {
        let mut stream = open(client, pipe).await?;
        // In TLS 1.3 a refused client certificate shows only with the first read.
        stream.write_all(b"x").await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Shakes hands over a pipe, and gives what each side says of it.
    async fn shake(
        tls: &Tls,
        client: rustls::ClientConfig,
    ) -> (std::io::Result<Accepted<DuplexStream>>, std::io::Result<()>) {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let client = async {
            let mut stream = connect(client, theirs).await?;
            let mut answer = [0];
            stream.read_exact(&mut answer).await.map(|_| ())
        };
        let server = async {
            let mut accepted = tls.accept(ours).await?;
            accepted.stream.write_all(b"y").await?;
            accepted.stream.flush().await?;
            Ok(accepted)
        };
        tokio::join!(server, client)
    }

    fn anyone(alpn: &[&str]) -> Clients {
        let alpn = alpn.iter().map(ToString::to_string).collect();
        Clients::Anyone { alpn }
    }

    const MAIL: &[&str] = &["mail.example.org"];

    /// NET.1, NET.2.
    #[tokio::test]
    async fn only_the_strong_suite_and_the_new_group_first() {
        let (ca, dir) = (Ca::new(), TempDir::new().unwrap());
        let tls = Tls::new(&ca.write(&dir, MAIL, (-1, 90)), anyone(&["imap"])).unwrap();
        let (server, client) = shake(&tls, ca.client(None)).await;
        client.unwrap();
        let accepted = server.unwrap();
        assert!(is_post_quantum(accepted.group));
        assert_eq!(accepted.peer, None);
        let suite = accepted.stream.get_ref().1.negotiated_cipher_suite();
        let suite = suite.unwrap().suite();
        assert_eq!(suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);

        let (server, _) = shake(&tls, ca.classical_client(None)).await;
        assert!(
            !is_post_quantum(server.unwrap().group),
            "taken, and counted"
        );

        for suites in [
            vec![crypto::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![crypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        ] {
            let weak = CryptoProvider {
                cipher_suites: suites,
                ..crypto::default_provider()
            };
            let mut trusted = RootCertStore::empty();
            trusted.add(ca.der.clone()).unwrap();
            let version = match weak.cipher_suites[0].tls13() {
                Some(_) => &rustls::version::TLS13,
                None => &rustls::version::TLS12,
            };
            let weak = rustls::ClientConfig::builder_with_provider(Arc::new(weak))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(trusted)
                .with_no_client_auth();
            let (server, client) = shake(&tls, weak).await;
            assert!(server.is_err() && client.is_err());
        }
    }

    /// RFC 7301: naming another protocol is refused, naming none isn't.
    #[tokio::test]
    async fn a_client_for_another_protocol_is_refused() {
        let (ca, dir) = (Ca::new(), TempDir::new().unwrap());
        let tls = Tls::new(&ca.write(&dir, MAIL, (-1, 90)), anyone(&["imap"])).unwrap();
        for (alpn, fine) in [("imap", true), ("http/1.1", false)] {
            let mut client = ca.client(None);
            client.alpn_protocols = vec![alpn.as_bytes().to_vec()];
            let (server, _) = shake(&tls, client).await;
            assert_eq!(server.is_ok(), fine, "{alpn}");
        }
    }

    /// NET.4, CRT.3.
    #[tokio::test]
    async fn a_peer_needs_a_certificate_from_the_service_ca() {
        let (ca, service, dir) = (Ca::new(), Ca::new(), TempDir::new().unwrap());
        let files = ca.write(&dir, MAIL, (-1, 90));
        let bundle = dir.path().join("service-ca.pem");
        std::fs::write(&bundle, &service.pem).unwrap();
        let clients = Clients::WithCertificate { ca: bundle.clone() };
        let tls = Tls::new(&files, clients).unwrap();

        let drain = || ca.client(Some((&service, "Drain.example.org")));
        let (server, client) = shake(&tls, drain()).await;
        client.unwrap();
        let peer = server.unwrap().peer.unwrap();
        assert_eq!(peer.names, ["drain.example.org"]);

        for other in [ca.client(None), ca.client(Some((&ca, "drain.example.org")))] {
            let (server, client) = shake(&tls, other).await;
            assert!(server.is_err() && client.is_err());
        }

        // NET.5: a bundle that can't be read changes nothing, and a good one does (CRT.5).
        let later = |n| SystemTime::now() + Duration::from_secs(n);
        let replace = |text: &str, n| {
            std::fs::write(&bundle, text).unwrap();
            let file = std::fs::File::options().write(true).open(&bundle).unwrap();
            file.set_modified(later(n)).unwrap();
            tls.reload();
        };
        replace("nothing", 10);
        assert!(shake(&tls, drain()).await.0.is_ok());
        replace(&ca.pem, 20);
        assert!(shake(&tls, drain()).await.0.is_err());
        let moved = ca.client(Some((&ca, "drain.example.org")));
        assert!(shake(&tls, moved).await.0.is_ok());
    }

    /// OBS.2, CRT.5: the certificate's failure is logged by `hopmail-core`, the bundle's here.
    #[test]
    fn a_file_that_cannot_be_reloaded_is_counted_once() {
        let _guard = crate::metrics::tests::log();
        let (ca, dir) = (Ca::new(), TempDir::new().unwrap());
        let files = ca.write(&dir, MAIL, (-1, 90));
        let bundle = dir.path().join("service-ca.pem");
        std::fs::write(&bundle, &ca.pem).unwrap();
        let clients = Clients::WithCertificate { ca: bundle.clone() };
        let tls = Tls::new(&files, clients).unwrap();
        tls.reload();
        assert_eq!(crate::metrics::take().errors, [].into());
        for file in [&files.cert, &bundle] {
            let good = std::fs::read(file).unwrap();
            let change = |text: &[u8], seconds| {
                std::fs::write(file, text).unwrap();
                let file = std::fs::File::options().write(true).open(file).unwrap();
                let at = SystemTime::now() + Duration::from_secs(seconds);
                file.set_modified(at).unwrap();
                tls.reload();
            };
            change(b"nothing", 10);
            let counted = crate::metrics::take().errors;
            assert_eq!(counted, [("tls".to_owned(), 1)].into());
            change(&good, 20);
            assert_eq!(crate::metrics::take().errors, [].into());
        }
    }

    #[test]
    fn every_certificate_in_use_is_watched() {
        let (ca, service, dir) = (Ca::new(), Ca::new(), TempDir::new().unwrap());
        let bundle = dir.path().join("service-ca.pem");
        let (old, _) = service.sign(&["old CA"], (-90, 5));
        std::fs::write(&bundle, format!("{}{}", service.pem, old.pem())).unwrap();
        let clients = Clients::WithCertificate { ca: bundle.clone() };
        let tls = Tls::new(&ca.write(&dir, MAIL, (-60, 10)), clients).unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let (first, soon) = tls.expiry(now);
        let files: Vec<_> = soon.iter().map(|(path, _)| path.clone()).collect();
        assert_eq!(files, [dir.path().join("cert.pem"), bundle]);
        assert!((first - now - 5 * 86_400).abs() < 10);
    }

    #[test]
    fn a_certificate_has_to_fit_its_key_and_name() {
        let (ca, dir) = (Ca::new(), TempDir::new().unwrap());
        let files = ca.write(&dir, MAIL, (-1, 90));
        assert!(check_certificate(&files, "mail.example.org").is_ok());
        let other = check_certificate(&files, "mail.example.net").unwrap_err();
        assert!(other.to_string().contains("isn't for mail.example.net"));
        std::fs::write(&files.key, KeyPair::generate().unwrap().serialize_pem()).unwrap();
        assert!(check_pair(&files).is_err());
        assert!(check_bundle(&files.key).is_err());
        assert!(check_bundle(&dir.path().join("none")).is_err());
    }
}
