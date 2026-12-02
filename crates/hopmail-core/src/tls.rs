//! TLS material from PEM files: server configs whose certificate reloads when the file changes,
//! and mutual-TLS client configs for the queue–drain link.
//!
//! Every config uses the aws-lc-rs provider, whose default key exchange prefers the post-quantum
//! hybrid X25519MLKEM768.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::{self, PemObject as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// The process-wide crypto provider. Installs it on first use.
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::CryptoProvider::install_default((*p).clone());
    p
}

/// Reads a PEM certificate chain.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pem = std::fs::read(path).map_err(|e| TlsError::Read(path.to_owned(), e))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad_pem(path, e))?;
    if certs.is_empty() {
        return Err(TlsError::Empty(path.to_owned(), "certificate"));
    }
    Ok(certs)
}

/// Reads a PEM private key (PKCS#8, PKCS#1 or SEC1).
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let pem = std::fs::read(path).map_err(|e| TlsError::Read(path.to_owned(), e))?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|e| match e {
        pem::Error::NoItemsFound => TlsError::Empty(path.to_owned(), "private key"),
        e => bad_pem(path, e),
    })
}

fn bad_pem(path: &Path, e: pem::Error) -> TlsError {
    TlsError::Read(
        path.to_owned(),
        std::io::Error::new(std::io::ErrorKind::InvalidData, e),
    )
}

fn certified_key(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, TlsError> {
    let chain = load_certs(cert)?;
    let key = load_key(key)?;
    let ck = CertifiedKey::from_der(chain, key, &provider()).map_err(TlsError::Rustls)?;
    Ok(Arc::new(ck))
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// A server certificate that follows its files: [`ReloadingCert::reload_if_changed`] (called on
/// a timer and on SIGHUP) swaps in the new certificate when either file's mtime moves. A file
/// that fails to load keeps the old certificate and is logged with `kind = "tls"`.
#[derive(Debug)]
pub struct ReloadingCert {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<(Arc<CertifiedKey>, Option<SystemTime>, Option<SystemTime>)>,
}

impl ReloadingCert {
    /// Loads the files now; fails if they can't be loaded.
    pub fn new(cert: &Path, key: &Path) -> Result<Arc<Self>, TlsError> {
        let ck = certified_key(cert, key)?;
        Ok(Arc::new(Self {
            cert: cert.to_owned(),
            key: key.to_owned(),
            current: RwLock::new((ck, mtime(cert), mtime(key))),
        }))
    }

    /// Reloads if either file changed. Returns whether a new certificate is in place.
    pub fn reload_if_changed(&self) -> bool {
        let (cm, km) = (mtime(&self.cert), mtime(&self.key));
        {
            let cur = self.current.read().expect("cert lock is never poisoned");
            if cur.1 == cm && cur.2 == km {
                return false;
            }
        }
        match certified_key(&self.cert, &self.key) {
            Ok(ck) => {
                *self.current.write().expect("cert lock is never poisoned") = (ck, cm, km);
                tracing::info!(cert = %self.cert.display(), "TLS certificate reloaded");
                true
            }
            Err(e) => {
                tracing::error!(kind = crate::telemetry::kind::TLS, error = %e, "TLS certificate reload failed; keeping the old one");
                false
            }
        }
    }

    /// Polls for changes every `every`, and on SIGHUP, until the task is dropped.
    pub fn watch(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            #[cfg(unix)]
            let mut hup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
            let mut tick = tokio::time::interval(every);
            loop {
                #[cfg(unix)]
                {
                    let hup_fut = async {
                        match hup.as_mut() {
                            Some(h) => {
                                h.recv().await;
                            }
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        _ = tick.tick() => {}
                        () = hup_fut => {}
                    }
                }
                #[cfg(not(unix))]
                tick.tick().await;
                this.reload_if_changed();
            }
        })
    }

    /// The certificate's modification time, for listeners that restart on change.
    pub fn version(&self) -> (Option<SystemTime>, Option<SystemTime>) {
        let cur = self.current.read().expect("cert lock is never poisoned");
        (cur.1, cur.2)
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.current.read().expect("cert lock is never poisoned").0,
        ))
    }
}

/// A server config for STARTTLS on port 25: any client, the reloading certificate.
pub fn smtp_server_config(cert: Arc<ReloadingCert>) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    Ok(Arc::new(cfg))
}

/// A root store holding only the CA in `ca` (PEM).
pub fn roots(ca: &Path) -> Result<rustls::RootCertStore, TlsError> {
    let mut store = rustls::RootCertStore::empty();
    for c in load_certs(ca)? {
        store.add(c).map_err(TlsError::Rustls)?;
    }
    Ok(store)
}

/// A client config that trusts only `ca` and presents `cert`/`key`: the queue–drain link.
pub fn mtls_client_config(
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> Result<rustls::ClientConfig, TlsError> {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(TlsError::Rustls)?
        .with_root_certificates(roots(ca)?)
        .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
        .map_err(TlsError::Rustls)
}

/// An HTTP client for the queue–drain link.
pub fn mtls_http_client(
    ca: &Path,
    cert: &Path,
    key: &Path,
    timeout: Duration,
) -> Result<reqwest::Client, TlsError> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(mtls_client_config(ca, cert, key)?)
        .timeout(timeout)
        .user_agent(concat!("hopmail/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| TlsError::Client(e.to_string()))
}

/// Why TLS material couldn't be used.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A file couldn't be read or parsed.
    #[error("reading {0}: {1}")]
    Read(PathBuf, #[source] std::io::Error),
    /// A file held nothing usable.
    #[error("{0} holds no {1}")]
    Empty(PathBuf, &'static str),
    /// rustls refused the material.
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    /// The HTTP client couldn't be built.
    #[error("HTTP client: {0}")]
    Client(String),
}
