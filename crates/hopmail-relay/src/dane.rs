//! The DANE check: whether the TLSA records published for this relay (`_25._tcp.<hostname>`)
//! match the certificate it presents. Senders that validate DNSSEC refuse to deliver over TLS
//! that doesn't match, and defer the mail, so a certificate renewed with a new key and no new
//! record stops their mail. The relay checks at startup and hourly, and warns (kind `tls`).
//!
//! It doesn't validate DNSSEC itself: it checks what's published, not whether senders will
//! trust it.

use std::sync::Arc;
use std::time::Duration;

use hopmail_core::telemetry::kind;
use rustls::pki_types::CertificateDer;
use sha2::Digest as _;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::auth::Verify;

/// One TLSA record (RFC 6698), as numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlsa {
    /// 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE.
    pub usage: u8,
    /// 0 the whole certificate, 1 its public key.
    pub selector: u8,
    /// 0 exact, 1 SHA-256, 2 SHA-512.
    pub matching: u8,
    /// The association data.
    pub data: Vec<u8>,
}

/// Whether `t` matches `chain` (leaf first): end-entity usages against the leaf, trust-anchor
/// usages against any certificate in it.
#[must_use]
pub fn matches(t: &Tlsa, chain: &[CertificateDer<'_>]) -> bool {
    let candidates: &[CertificateDer<'_>] = match t.usage {
        1 | 3 => chain.get(..1).unwrap_or_default(),
        0 | 2 => chain,
        _ => return false,
    };
    candidates.iter().any(|c| {
        let selected: Vec<u8> = match t.selector {
            0 => c.as_ref().to_vec(),
            1 => match webpki::EndEntityCert::try_from(c) {
                Ok(ee) => ee.subject_public_key_info().as_ref().to_vec(),
                Err(_) => return false,
            },
            _ => return false,
        };
        match t.matching {
            0 => selected == t.data,
            1 => sha2::Sha256::digest(&selected).as_slice() == t.data,
            2 => sha2::Sha512::digest(&selected).as_slice() == t.data,
            _ => false,
        }
    })
}

/// Checks now and then hourly until `shutdown`.
pub async fn watch(
    verify: Arc<dyn Verify>,
    hostname: String,
    cert: Arc<hopmail_core::tls::ReloadingCert>,
    mut shutdown: watch::Receiver<bool>,
) {
    let name = format!("_25._tcp.{hostname}.");
    loop {
        match verify.tlsa(&name).await {
            Ok(records) if records.is_empty() => {
                debug!(%name, "no TLSA records; DANE isn't in use");
            }
            Ok(records) => {
                let chain = cert.chain();
                if records.iter().any(|t| matches(t, &chain)) {
                    info!(%name, "the TLSA records match the certificate");
                } else {
                    warn!(kind = kind::TLS, %name, "no TLSA record matches the certificate: senders that use DANE will defer mail. Publish a record for the current key (3 1 1 is its SHA-256), or keep the key across renewals");
                }
            }
            Err(e) => debug!(%name, error = %e, "looking up TLSA records failed"),
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(3600)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    fn chain() -> Vec<CertificateDer<'static>> {
        use rustls::pki_types::pem::PemObject as _;
        let pem = include_bytes!("../tests/fixtures/dane-cert.pem");
        CertificateDer::pem_slice_iter(pem)
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn t(usage: u8, selector: u8, matching: u8, hex: &str) -> Tlsa {
        Tlsa {
            usage,
            selector,
            matching,
            data: hex::decode(hex).unwrap(),
        }
    }

    // Digests computed independently with openssl.
    const SPKI_SHA256: &str = "56c7c15b9b780a4235f3d447c9c98a26a62bd9312ccc1bd8f70810f76ea0e934";
    const CERT_SHA256: &str = "9f86d1a636742b1a83a5d06d30dfdd63178a1b23c500c07e1231aa220f83ac99";

    #[test]
    fn records_match_the_certificate() {
        let c = chain();
        assert!(matches(&t(3, 1, 1, SPKI_SHA256), &c));
        assert!(matches(&t(3, 0, 1, CERT_SHA256), &c));
        assert!(matches(&t(2, 0, 1, CERT_SHA256), &c));
        assert!(!matches(&t(3, 1, 1, CERT_SHA256), &c));
        assert!(!matches(&t(3, 1, 9, SPKI_SHA256), &c));
    }
}
