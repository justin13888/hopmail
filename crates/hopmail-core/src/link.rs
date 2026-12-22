//! The link between relay and drain: QUIC (RFC 9000) over TLS 1.3, each side authenticated by a
//! raw Ed25519 public key (RFC 7250) that the other side pins. No certificates, no CA.
//!
//! - The drain dials; the relay listens. The relay then opens one bidirectional stream per
//!   message, so the drain needs no inbound port and a slow message never blocks the others.
//! - Cryptography is fixed: `TLS_AES_256_GCM_SHA384`, key exchange `X25519MLKEM768` (post-quantum
//!   hybrid), signatures Ed25519. Nothing else is offered or accepted. QUIC's Initial packets use
//!   AES-128-GCM with keys derived from the connection id, as RFC 9001 requires of every QUIC
//!   implementation; they carry only the handshake, which the pinned keys then authenticate.
//! - No 0-RTT. ALPN `hopmail/1`; a future incompatible protocol gets a new ALPN.
//! - The path MTU is discovered (DPLPMTUD, RFC 8899). `initial_mtu` only skips the probing on a
//!   path known to carry more than 1200-byte datagrams.
//!
//! The link key is separate from the sealing key on purpose: it proves which relay and which
//! drain are talking, and is useless for opening mail. Losing it to an attacker lets them pose as
//! a drain and receive sealed mail they can't open.
//!
//! Frames on a stream are a 4-byte big-endian length and a JSON object; readers ignore fields they
//! don't know, so either side may add some.

use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs as provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::secret::{SecretVec, Zeroizing};

/// The ALPN protocol id.
pub const ALPN: &[u8] = b"hopmail/1";

/// The name the drain asks for. Raw public keys carry no names, so it only satisfies the API.
pub const SERVER_NAME: &str = "hopmail-relay";

/// The largest frame either side reads.
pub const MAX_FRAME: usize = 64 << 10;

/// DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410); the 32-byte key follows.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Why the link couldn't be set up.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// Reading or writing a key file.
    #[error("{0}: {1}")]
    Io(String, #[source] std::io::Error),
    /// A key that isn't an Ed25519 key in the expected form.
    #[error("{0}")]
    Key(String),
    /// TLS or QUIC configuration.
    #[error("link TLS: {0}")]
    Tls(String),
}

/// An Ed25519 public key, written `ed25519:<base64>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    fn spki(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(44);
        v.extend_from_slice(&ED25519_SPKI_PREFIX);
        v.extend_from_slice(&self.0);
        v
    }

    fn from_spki(der: &[u8]) -> Option<Self> {
        let raw = der.strip_prefix(&ED25519_SPKI_PREFIX[..])?;
        Some(Self(raw.try_into().ok()?))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(self.0)
        )
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for PublicKey {
    type Err = LinkError;
    fn from_str(s: &str) -> Result<Self, LinkError> {
        let bad = || {
            LinkError::Key(format!(
                "`{s}` isn't a link public key (`ed25519:<base64>`)"
            ))
        };
        let b64 = s.trim().strip_prefix("ed25519:").ok_or_else(bad)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| bad())?;
        Ok(Self(raw.try_into().map_err(|_| bad())?))
    }
}

impl Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// This side's link key: an Ed25519 private key.
#[derive(Clone)]
pub struct LinkKey {
    signer: Arc<dyn SigningKey>,
    public: PublicKey,
}

impl fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinkKey({})", self.public)
    }
}

impl LinkKey {
    /// Reads a PKCS#8 PEM Ed25519 key, as [`LinkKey::create`] writes.
    pub fn load(path: &Path) -> Result<Self, LinkError> {
        let pem = std::fs::read(path)
            .map(Zeroizing::new)
            .map_err(|e| LinkError::Io(path.display().to_string(), e))?;
        Self::from_pem(&pem).map_err(|e| LinkError::Key(format!("{}: {e}", path.display())))
    }

    fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem)
            .map_err(|e| format!("not a PKCS#8 PEM private key ({e})"))?;
        let signer =
            provider::sign::any_eddsa_type(&der).map_err(|_| "not an Ed25519 key".to_owned())?;
        if signer.algorithm() != rustls::SignatureAlgorithm::ED25519 {
            return Err("not an Ed25519 key".into());
        }
        let spki = signer
            .public_key()
            .ok_or_else(|| "no public key".to_owned())?;
        let public = PublicKey::from_spki(spki.as_ref())
            .ok_or_else(|| "unexpected public key encoding".to_owned())?;
        Ok(Self { signer, public })
    }

    /// Loads the key at `path`, or generates one there (mode 0600) if the file doesn't exist.
    /// Returns the key and whether it was created.
    pub fn create(path: &Path) -> Result<(Self, bool), LinkError> {
        match std::fs::metadata(path) {
            Ok(_) => return Ok((Self::load(path)?, false)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(LinkError::Io(path.display().to_string(), e)),
        }
        let pem = generate_pem()?;
        crate::cli::write_private(path, &pem)
            .map_err(|e| LinkError::Io(path.display().to_string(), e))?;
        let key = Self::from_pem(&pem).map_err(LinkError::Key)?;
        Ok((key, true))
    }

    /// The public half, for the other side's config.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.public
    }

    fn certified(&self) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(self.public.spki())],
            Arc::clone(&self.signer),
        ))
    }
}

fn generate_pem() -> Result<SecretVec, LinkError> {
    use aws_lc_rs::signature::Ed25519KeyPair;
    let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| LinkError::Key("generating an Ed25519 key failed".into()))?;
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(doc.as_ref()));
    let mut pem = SecretVec::with_capacity(b64.len() + 128);
    pem.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.extend_from_slice(line);
        pem.extend_from_slice(b"\n");
    }
    pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    Ok(pem)
}

/// The only cryptography the link uses.
fn crypto() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![provider::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![provider::kx_group::X25519MLKEM768],
        ..provider::default_provider()
    })
}

/// The suite for QUIC Initial packets (RFC 9001 §5.2), never used for traffic.
fn initial_suite() -> Result<rustls::quic::Suite, LinkError> {
    provider::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(rustls::Tls13CipherSuite::quic_suite)
        .ok_or_else(|| LinkError::Tls("no QUIC initial suite".into()))
}

/// Accepts exactly one raw public key, in either direction.
#[derive(Debug)]
struct Pinned {
    spki: Vec<u8>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl Pinned {
    fn new(peer: PublicKey) -> Arc<Self> {
        Arc::new(Self {
            spki: peer.spki(),
            algorithms: provider::default_provider().signature_verification_algorithms,
        })
    }

    fn check(&self, presented: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        // Both are public keys: no secret to protect from a timing side channel.
        if presented.as_ref() == self.spki.as_slice() {
            Ok(())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        self.check(cert)?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.algorithms,
        )
    }

    fn no_tls12() -> rustls::Error {
        rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic)
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(Self::no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(Self::no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Transport settings both sides share.
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    /// Skip path MTU probing from 1200 bytes and start here.
    pub initial_mtu: Option<u16>,
    /// How many messages may be in flight at once (streams the drain accepts).
    pub streams: u32,
}

/// The connection is dropped after this long without a packet; the drain sends keep-alives at a
/// third of it.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn transport(t: Tuning, accept_streams: u32) -> Result<quinn::TransportConfig, LinkError> {
    let mut c = quinn::TransportConfig::default();
    c.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .map_err(|_| LinkError::Tls("idle timeout".into()))?,
    ))
    .keep_alive_interval(Some(IDLE_TIMEOUT / 3))
    .max_concurrent_bidi_streams(accept_streams.into())
    .max_concurrent_uni_streams(0u32.into())
    // Bounded, so `memory` can count them.
    .stream_receive_window(crate::memory::LINK_STREAM_WINDOW.try_into().map_err(|_| LinkError::Tls("window".into()))?)
    .receive_window(
        (crate::memory::LINK_STREAM_WINDOW * u64::from(t.streams.max(1)))
            .try_into()
            .map_err(|_| LinkError::Tls("window".into()))?,
    )
    .send_window(crate::memory::LINK_SEND_WINDOW);
    if let Some(m) = t.initial_mtu {
        c.initial_mtu(m.max(1200));
    }
    Ok(c)
}

/// The relay's side: accepts only the drain holding `peer`, and accepts no streams from it.
pub fn server_config(
    key: &LinkKey,
    peer: PublicKey,
    t: Tuning,
) -> Result<quinn::ServerConfig, LinkError> {
    let tls_err = |e: rustls::Error| LinkError::Tls(e.to_string());
    let mut tls = rustls::ServerConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_client_cert_verifier(Pinned::new(peer))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(key.certified()),
        ));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let quic =
        quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), initial_suite()?)
            .map_err(|e| LinkError::Tls(e.to_string()))?;
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(quic));
    c.transport_config(Arc::new(transport(t, 0)?));
    Ok(c)
}

/// The drain's side: talks only to the relay holding `peer`, and accepts `t.streams` messages
/// at once.
pub fn client_config(
    key: &LinkKey,
    peer: PublicKey,
    t: Tuning,
) -> Result<quinn::ClientConfig, LinkError> {
    let tls_err = |e: rustls::Error| LinkError::Tls(e.to_string());
    let mut tls = rustls::ClientConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Pinned::new(peer))
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(key.certified()),
        ));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    let quic =
        quinn::crypto::rustls::QuicClientConfig::with_initial(Arc::new(tls), initial_suite()?)
            .map_err(|e| LinkError::Tls(e.to_string()))?;
    let mut c = quinn::ClientConfig::new(Arc::new(quic));
    c.transport_config(Arc::new(transport(t, t.streams.max(1))?));
    Ok(c)
}

/// A message's place in the relay's ledger: `n` counts up from 1, without gaps, within each
/// `epoch` (one per relay start).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq {
    /// The relay start it belongs to.
    pub epoch: u64,
    /// Its number within the epoch.
    pub n: u64,
}

impl std::fmt::Display for Seq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.epoch, self.n)
    }
}

/// Relay → drain, the first frame on each stream.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Request {
    /// A sealed message of `size` bytes follows; answered with a [`Verdict`].
    Offer(Offer),
    /// The relay's side of the ledger; answered with a [`StatusAck`].
    Status(Status),
    /// Stored fields sealed for the drain, to seal again; answered with a [`Resealed`].
    Reseal(Reseal),
    /// Anything a newer relay may send that this drain doesn't know; the stream is dropped.
    #[serde(other)]
    Unknown,
}

/// A sealed message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Offer {
    /// The message id.
    pub id: String,
    /// Sealed bytes that follow the frame.
    pub size: u64,
    /// Its place in the ledger.
    #[serde(default)]
    pub seq: Option<Seq>,
}

/// Every ledger number the relay hasn't seen settled. Any number below `next` in `epoch` that
/// isn't here was answered `durable` by the drain: if the drain has no record of it, it's lost.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    /// The relay's current epoch.
    pub epoch: u64,
    /// The next number it will hand out in `epoch`.
    pub next: u64,
    /// Numbers, in any epoch, whose message the relay still holds or is handing over: inclusive
    /// runs `[epoch, from, to]`.
    pub open: Vec<(u64, u64, u64)>,
    /// Numbers handed out for a message that was then neither taken nor spooled (the sender got
    /// a 4xx). Repeated until acknowledged.
    pub void: Vec<Seq>,
}

impl Status {
    /// Whether `s` is in [`Self::open`].
    #[must_use]
    pub fn is_open(&self, s: Seq) -> bool {
        self.open
            .iter()
            .any(|&(e, from, to)| e == s.epoch && (from..=to).contains(&s.n))
    }

    /// Packs sorted numbers into runs.
    #[must_use]
    pub fn runs(sorted: impl IntoIterator<Item = Seq>) -> Vec<(u64, u64, u64)> {
        let mut out: Vec<(u64, u64, u64)> = Vec::new();
        for s in sorted {
            match out.last_mut() {
                Some((e, _, to)) if *e == s.epoch && *to + 1 == s.n => *to = s.n,
                _ => out.push((s.epoch, s.n, s.n)),
            }
        }
        out
    }
}

/// Drain → relay: the status is recorded.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusAck {}

/// The largest status frame: room for a full spool of scattered numbers. Re-seal requests and
/// their answers are bounded by it too.
pub const MAX_STATUS_FRAME: usize = 16 << 20;

/// The most items in one [`Reseal`]. A sealed target or note is a few kilobytes (each
/// post-quantum stanza is about 1.5 kB of base64), so a full request stays far below
/// [`MAX_STATUS_FRAME`].
pub const MAX_RESEAL_ITEMS: usize = 256;

/// The most bytes of items in one [`Reseal`], unless a single item is larger. A quarter of
/// [`MAX_STATUS_FRAME`]: the answer is longer than the request when a key is added.
pub const MAX_RESEAL_BYTES: usize = MAX_STATUS_FRAME / 4;

/// Splits `items` into [`Reseal`]-sized batches, in order.
#[must_use]
pub fn reseal_batches(items: &[String]) -> Vec<&[String]> {
    let mut out = Vec::new();
    let (mut from, mut bytes) = (0, 0);
    for (i, item) in items.iter().enumerate() {
        if i > from && (i - from == MAX_RESEAL_ITEMS || bytes + item.len() > MAX_RESEAL_BYTES) {
            out.push(&items[from..i]);
            (from, bytes) = (i, 0);
        }
        bytes += item.len();
    }
    if from < items.len() {
        out.push(&items[from..]);
    }
    out
}

/// Stored fields sealed for the drain (user and alias targets, alias notes), each base64 of a
/// sealed hopmail frame, as the relay keeps them. The drain opens each and seals it again to its
/// own `drain.seal_recipients`; the relay can't open them, and never chooses the keys.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reseal {
    /// At most [`MAX_RESEAL_ITEMS`].
    pub items: Vec<String>,
}

/// Drain → relay: the answer to a [`Reseal`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resealed {
    /// One per requested item, in order: sealed again, or `None` where it didn't open.
    pub items: Vec<Option<String>>,
    /// The keys they're sealed to, `age1pq1…`, sorted. Empty when the drain has no
    /// `seal_recipients` and sealed nothing.
    pub recipients: Vec<String>,
    /// Why nothing, or not everything, was sealed again.
    #[serde(default)]
    pub detail: String,
}

/// What became of an offered message.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The drain has it on disk, fsynced: the relay deletes its copy.
    Durable,
    /// The drain can't take it now (its disk, a receive in progress); offer it again later.
    Deferred,
    /// The drain will never take it (over its size limit); it stays, and an operator is alerted.
    Rejected,
    /// Anything a newer drain may say that this relay doesn't know: treated as `deferred`.
    #[serde(other)]
    Unknown,
}

/// Drain → relay, last on each stream.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Verdict {
    /// The outcome.
    pub outcome: Outcome,
    /// Why, when it isn't `durable`.
    #[serde(default)]
    pub detail: String,
}

/// Writes one frame.
pub async fn write_frame<T: Serialize>(
    send: &mut quinn::SendStream,
    value: &T,
) -> Result<(), String> {
    let body = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let len = u32::try_from(body.len()).map_err(|_| "frame too large".to_owned())?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())
}

/// Reads one frame of at most [`MAX_FRAME`] bytes.
pub async fn read_frame<T: serde::de::DeserializeOwned>(
    recv: &mut quinn::RecvStream,
) -> Result<T, String> {
    read_frame_max(recv, MAX_FRAME).await
}

/// Reads one frame of at most `max` bytes.
pub async fn read_frame_max<T: serde::de::DeserializeOwned>(
    recv: &mut quinn::RecvStream,
    max: usize,
) -> Result<T, String> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(format!("frame of {len} bytes is over the limit"));
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| format!("bad frame: {e}"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    fn key(dir: &Path, name: &str) -> LinkKey {
        LinkKey::create(&dir.join(name)).unwrap().0
    }

    #[test]
    fn keys_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (k, created) = LinkKey::create(&dir.path().join("a.key")).unwrap();
        assert!(created);
        let (again, created) = LinkKey::create(&dir.path().join("a.key")).unwrap();
        assert!(!created, "an existing key is kept");
        assert_eq!(k.public(), again.public());
        let shown = k.public().to_string();
        assert!(shown.starts_with("ed25519:"), "{shown}");
        assert_eq!(shown.parse::<PublicKey>().unwrap(), k.public());
        assert!("ed25519:AAAA".parse::<PublicKey>().is_err());
        assert!(
            format!("{k:?}").contains(&shown),
            "Debug shows only the public key"
        );
    }

    async fn pair(
        relay: &LinkKey,
        relay_pins: PublicKey,
        drain: &LinkKey,
        drain_pins: PublicKey,
    ) -> Result<(quinn::Connection, quinn::Connection), String> {
        let t = Tuning {
            initial_mtu: None,
            streams: 4,
        };
        let server = quinn::Endpoint::server(
            server_config(relay, relay_pins, t).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_config(drain, drain_pins, t).unwrap());
        let accept = tokio::spawn(async move {
            let inc = server.accept().await.unwrap();
            inc.await.map_err(|e| e.to_string())
        });
        let c = client
            .connect(addr, SERVER_NAME)
            .unwrap()
            .await
            .map_err(|e| e.to_string())?;
        let s = accept.await.unwrap()?;
        Ok((s, c))
    }

    #[tokio::test]
    async fn pinned_peers_connect_and_exchange_frames() {
        let dir = tempfile::tempdir().unwrap();
        let (r, d) = (key(dir.path(), "r"), key(dir.path(), "d"));
        let (relay, drain) = pair(&r, d.public(), &d, r.public()).await.unwrap();
        let hs = relay
            .handshake_data()
            .unwrap()
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap();
        assert_eq!(hs.protocol.as_deref(), Some(ALPN));

        let offer = Request::Offer(Offer {
            id: "m1".into(),
            size: 3,
            seq: Some(Seq { epoch: 1, n: 1 }),
        });
        let o2 = offer.clone();
        let relay_side = tokio::spawn(async move {
            let (mut send, mut recv) = relay.open_bi().await.unwrap();
            write_frame(&mut send, &o2).await.unwrap();
            send.write_all(b"abc").await.unwrap();
            send.finish().unwrap();
            (read_frame::<Verdict>(&mut recv).await.unwrap(), relay)
        });
        let (mut send, mut recv) = drain.accept_bi().await.unwrap();
        assert_eq!(read_frame::<Request>(&mut recv).await.unwrap(), offer);
        let mut body = [0u8; 3];
        recv.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"abc");
        write_frame(
            &mut send,
            &serde_json::json!({"outcome": "durable", "later": 1}),
        )
        .await
        .unwrap();
        send.finish().unwrap();
        let (v, _relay) = relay_side.await.unwrap();
        assert_eq!(v.outcome, Outcome::Durable, "unknown fields are ignored");

        // The relay grants the drain no streams of its own.
        let blocked = tokio::time::timeout(Duration::from_millis(300), drain.open_bi()).await;
        assert!(blocked.is_err(), "the drain can't open a stream");
    }

    #[tokio::test]
    async fn the_wrong_key_is_refused_both_ways() {
        let dir = tempfile::tempdir().unwrap();
        let (r, d, x) = (
            key(dir.path(), "r"),
            key(dir.path(), "d"),
            key(dir.path(), "x"),
        );
        // A drain the relay doesn't know.
        assert!(pair(&r, d.public(), &x, r.public()).await.is_err());
        // A relay the drain doesn't know.
        assert!(pair(&x, d.public(), &d, r.public()).await.is_err());
    }

    #[test]
    fn unknown_outcomes_read_as_unknown() {
        let v: Verdict = serde_json::from_str(r#"{"outcome":"delivered"}"#).unwrap();
        assert_eq!(v.outcome, Outcome::Unknown);
    }

    #[test]
    fn requests_are_tagged_and_unknown_ones_parse() {
        let r: Request =
            serde_json::from_str(r#"{"type":"offer","id":"a","size":1,"later":true}"#).unwrap();
        assert_eq!(
            r,
            Request::Offer(Offer {
                id: "a".into(),
                size: 1,
                seq: None
            })
        );
        let r: Request = serde_json::from_str(r#"{"type":"rekey","x":1}"#).unwrap();
        assert_eq!(r, Request::Unknown);
    }

    #[test]
    fn status_runs() {
        let s = |epoch, n| Seq { epoch, n };
        let runs = Status::runs([s(1, 4), s(1, 5), s(1, 7), s(2, 1), s(2, 2)]);
        assert_eq!(runs, vec![(1, 4, 5), (1, 7, 7), (2, 1, 2)]);
        let st = Status {
            open: runs,
            ..Status::default()
        };
        assert!(st.is_open(s(1, 5)) && st.is_open(s(2, 2)));
        assert!(!st.is_open(s(1, 6)) && !st.is_open(s(3, 1)));
    }

    #[test]
    fn reseal_batches_are_bounded_by_count_and_bytes() {
        let small = vec!["x".to_owned(); MAX_RESEAL_ITEMS * 2 + 1];
        let sizes = |v: &[String]| {
            reseal_batches(v)
                .iter()
                .map(|b| b.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(sizes(&small), [MAX_RESEAL_ITEMS, MAX_RESEAL_ITEMS, 1]);
        assert_eq!(sizes(&[]), [0; 0]);
        // An item over the limit on its own still goes, alone.
        let third = "x".repeat(MAX_RESEAL_BYTES / 3);
        let huge = "x".repeat(MAX_RESEAL_BYTES + 1);
        let mixed = [
            third.clone(),
            third.clone(),
            third.clone(),
            third,
            huge,
            "x".into(),
        ];
        assert_eq!(sizes(&mixed), [3, 1, 1, 1]);
        assert_eq!(reseal_batches(&mixed).concat(), mixed);
    }
}
