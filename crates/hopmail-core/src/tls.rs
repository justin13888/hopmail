//! TLS material from PEM files: certificates that reload when their files change, for the SMTP
//! server config and for the drain's side of TLS to downstream, and the CA roots for the latter. The
//! link has its own (`crate::link`).
//!
//! Every config uses the aws-lc-rs provider. As rustls is built here, its default key exchange
//! supports the post-quantum hybrid X25519MLKEM768 but lists it last, after the classical groups. A
//! config that has to prefer it says so itself, as the drain's for downstream does.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::{self, PemObject as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use x509_parser::prelude::FromDer as _;

/// How often certificate files are looked at (NET.5).
pub const LOOK: Duration = Duration::from_secs(60);
/// How often a certificate that expires soon is mentioned (NET.6).
pub const REMIND: Duration = Duration::from_hours(24);

/// The process-wide crypto provider, classical groups first. Installs it on first use.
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

/// A certificate that follows its files, for a server or a client:
/// [`ReloadingCert::reload_if_changed`] (called on a timer and on SIGHUP) swaps in the new
/// certificate when either file's mtime moves. A file that fails to load keeps the old certificate
/// and is logged with `kind = "tls"`.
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

    /// Reloads if either file changed, and logs what came of it. Returns whether a new certificate
    /// is in place.
    pub fn reload_if_changed(&self) -> bool {
        self.try_reload().unwrap_or_else(|e| {
            tracing::error!(kind = crate::telemetry::kind::TLS, error = %e, "TLS certificate reload failed; keeping the old one");
            false
        })
    }

    /// [`reload_if_changed`](Self::reload_if_changed), leaving it to the caller to report why the
    /// files couldn't be loaded. The old certificate stays, and the next call tries again.
    pub fn try_reload(&self) -> Result<bool, TlsError> {
        let (cm, km) = (mtime(&self.cert), mtime(&self.key));
        {
            let cur = self.current.read().expect("cert lock is never poisoned");
            if cur.1 == cm && cur.2 == km {
                return Ok(false);
            }
        }
        let ck = certified_key(&self.cert, &self.key)?;
        *self.current.write().expect("cert lock is never poisoned") = (ck, cm, km);
        tracing::info!(cert = %self.cert.display(), "TLS certificate reloaded");
        Ok(true)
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

    fn current(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.current.read().expect("cert lock is never poisoned").0)
    }

    /// The certificate chain in use, leaf first.
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        self.current().cert.clone()
    }

    /// The certificate's file.
    pub fn path(&self) -> &Path {
        &self.cert
    }

    /// The certificate's modification time, for listeners that restart on change.
    pub fn version(&self) -> (Option<SystemTime>, Option<SystemTime>) {
        let cur = self.current.read().expect("cert lock is never poisoned");
        (cur.1, cur.2)
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// The same certificate whichever CAs the server names: there's no other to choose.
impl ResolvesClientCert for ReloadingCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// When a certificate is valid, in seconds since 1970.
#[derive(Clone, Copy, Debug)]
pub struct Validity {
    /// The first second it is.
    pub from: i64,
    /// The last second it is.
    pub until: i64,
}

impl Validity {
    /// That of `cert`, if it can be read.
    pub fn of(cert: &CertificateDer<'_>) -> Option<Self> {
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
        Some(Self {
            from: cert.validity().not_before.timestamp(),
            until: cert.validity().not_after.timestamp(),
        })
    }

    /// NET.6: within 14 days of the end, or a third of its life if that's shorter.
    pub fn ends_soon(self, now: i64) -> bool {
        const DAY: i64 = 86_400;
        let notice = (14 * DAY).min((self.until - self.from) / 3);
        now >= self.until - notice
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ends_soon_14_days_ahead_or_a_third_of_a_short_life() {
        let soon = |from: i64, until: i64| {
            let (from, until) = (from * 86_400, until * 86_400);
            Validity { from, until }.ends_soon(0)
        };
        assert!(!soon(-76, 15));
        assert!(soon(-76, 14));
        assert!(!soon(-4, 3), "seven days, a third is two and a bit");
        assert!(soon(-5, 2));
        assert!(soon(-90, -1), "over");
    }
}
