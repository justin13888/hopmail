//! Email authentication: SPF at MAIL, DKIM, ARC and DMARC once DATA ends.
//!
//! DKIM body hashes are computed as the message streams (mail-auth's `MessageStream` keeps only
//! the header section), so verifying never needs the whole message in memory.
//!
//! The checks sit behind [`Verify`] so the SMTP session can be tested without DNS.

use std::net::IpAddr;
use std::sync::Arc;

use mail_auth::spf::verify::SpfParameters;
use mail_auth::stream::MessageStream;
use mail_auth::{
    AuthenticationResults, DkimResult, DmarcResult, DnsCache, MessageAuthenticator, SpfResult,
};

/// SPF's verdict on a session's MAIL FROM, or its HELO for the null sender.
#[derive(Clone, Debug)]
pub struct Spf {
    /// `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror` or `permerror`.
    pub result: &'static str,
    /// The domain checked (MAIL FROM's, or HELO's for the null sender).
    pub domain: String,
    /// The `spf=` clause for `Authentication-Results`.
    pub clause: String,
    /// mail-auth's own output, which DMARC needs.
    pub raw: Option<Arc<mail_auth::SpfOutput>>,
}

impl Spf {
    /// True when SPF passed for `domain` or a subdomain of it.
    pub fn passes_for(&self, domain: &str) -> bool {
        self.result == "pass" && domain_within(&self.domain, domain)
    }
}

/// Everything decided at the end of DATA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// `d=` of every DKIM signature that verified.
    pub dkim_pass: Vec<String>,
    /// DMARC failed under `p=reject`.
    pub dmarc_reject: bool,
    /// The `Authentication-Results` header value (without the field name).
    pub header: String,
    /// Per-method results for metrics: (`dkim`|`dmarc`|`arc`, result).
    pub results: Vec<(&'static str, &'static str)>,
}

impl Verdict {
    /// True when a DKIM signature from `domain` (or a subdomain) verified.
    pub fn dkim_passes_for(&self, domain: &str) -> bool {
        self.dkim_pass.iter().any(|d| domain_within(d, domain))
    }
}

/// Whether `d` is `parent` or a subdomain of it.
pub fn domain_within(d: &str, parent: &str) -> bool {
    let (d, p) = (
        d.trim_end_matches('.').to_ascii_lowercase(),
        parent.trim_end_matches('.').to_ascii_lowercase(),
    );
    d == p || d.ends_with(&format!(".{p}"))
}

/// Accumulates a message for verification as it streams.
pub struct Accumulator(MessageStream);

impl std::fmt::Debug for Accumulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Accumulator")
    }
}

impl Accumulator {
    /// A fresh accumulator.
    pub fn new() -> Self {
        Self(MessageStream::new())
    }

    /// Feeds message bytes.
    pub fn write(&mut self, chunk: &[u8]) {
        self.0.write(chunk);
    }
}

impl Default for Accumulator {
    fn default() -> Self {
        Self::new()
    }
}

/// The session facts the checks need.
#[derive(Clone, Debug)]
pub struct Envelope<'a> {
    /// Client address.
    pub ip: IpAddr,
    /// EHLO name.
    pub helo: &'a str,
    /// MAIL FROM.
    pub mail_from: &'a str,
}

/// The checks.
pub trait Verify: Send + Sync + 'static {
    /// SPF for MAIL FROM, or for HELO when MAIL FROM is the null sender.
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>>;

    /// DKIM, ARC and DMARC over the streamed message.
    fn verify<'a>(
        &'a self,
        env: Envelope<'a>,
        spf: &'a Spf,
        message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

    /// TLSA records at `name`, for the DANE check; `Ok(vec![])` when there are none.
    fn tlsa<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<crate::dane::Tlsa>, String>> + Send + 'a>>
    {
        let _ = name;
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The DNS cache mail-auth is handed: none in a real build; with `fuzzing`, the fixed records
/// [`Dns::fixed`] answers from.
#[cfg(not(feature = "fuzzing"))]
type Records = mail_auth::NoCache;
#[cfg(feature = "fuzzing")]
type Records = fixed::Records;

/// The real checks, over DNS.
pub struct Dns {
    auth: Arc<MessageAuthenticator>,
    hostname: String,
    /// Answers every lookup in place of DNS; set only by [`Dns::fixed`].
    records: Option<Arc<Records>>,
}

impl Dns {
    /// `resolver` is `system`, `cloudflare`, `google` or `quad9`.
    pub fn new(resolver: &str, hostname: &str) -> Result<Self, String> {
        let auth = match resolver {
            "system" => MessageAuthenticator::new_system_conf(),
            "cloudflare" => MessageAuthenticator::new_cloudflare(),
            "google" => MessageAuthenticator::new_google(),
            "quad9" => MessageAuthenticator::new_quad9(),
            other => {
                return Err(format!(
                    "relay.auth.resolver `{other}`: use system, cloudflare, google or quad9"
                ));
            }
        }
        .map_err(|e| format!("DNS resolver: {e}"))?;
        Ok(Self {
            auth: Arc::new(auth),
            hostname: hostname.to_owned(),
            records: None,
        })
    }

    /// Checks that answer DNS from `txt` (name, TXT record) alone, and every other name and
    /// record type with NXDOMAIN: no lookup leaves the process. For `fuzz/`.
    ///
    /// A name holding `._domainkey.` is read as a DKIM key, one starting `_dmarc.` as a DMARC
    /// record, and any other as SPF.
    #[cfg(feature = "fuzzing")]
    pub fn fixed(hostname: &str, txt: &[(&str, &str)]) -> Self {
        use mail_auth::hickory_resolver::config::{ResolverConfig, ResolverOpts};
        // No name servers, so a lookup the records don't answer fails instead of going out.
        let auth = MessageAuthenticator::new(
            ResolverConfig::from_name_servers(Vec::new()),
            ResolverOpts::default(),
        )
        .expect("a resolver with no name servers builds");
        Self {
            auth: Arc::new(auth),
            hostname: hostname.to_owned(),
            records: Some(Arc::new(fixed::Records::new(txt))),
        }
    }

    /// `input` with the fixed records as its cache, when there are any.
    fn params<P>(&self, input: P) -> mail_auth::Parameters<'_, P, Records> {
        mail_auth::Parameters {
            input,
            cache: self.records.as_deref(),
        }
    }
}

fn spf_name(r: SpfResult) -> &'static str {
    match r {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

fn dkim_name(r: &DkimResult) -> &'static str {
    match r {
        DkimResult::Pass => "pass",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::Fail(_) => "fail",
        DkimResult::PermError(_) => "permerror",
        DkimResult::TempError(_) => "temperror",
        DkimResult::None => "none",
    }
}

fn dmarc_name(r: &DmarcResult) -> &'static str {
    match r {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

fn arc_name(r: &DkimResult) -> &'static str {
    dkim_name(r)
}

fn iprev_name(r: &mail_auth::IprevResult) -> &'static str {
    match r {
        mail_auth::IprevResult::Pass => "pass",
        mail_auth::IprevResult::Fail(_) => "fail",
        mail_auth::IprevResult::TempError(_) => "temperror",
        mail_auth::IprevResult::PermError(_) => "permerror",
        mail_auth::IprevResult::None => "none",
    }
}

/// The SPF identity to check (RFC 7208 §2.4): MAIL FROM, or HELO for the null sender.
///
/// mail-auth's `helo_and_mail_from` is not used: it stops at a HELO `fail` and reports that
/// instead, so a forwarder whose HELO name's record doesn't list it never gets a MAIL FROM
/// result, and a handoff class's `spf_domain` can't match.
fn spf_params<'a>(env: &Envelope<'a>, hostname: &'a str) -> SpfParameters<'a> {
    if env.mail_from.is_empty() {
        SpfParameters::helo(env.ip, env.helo, hostname)
    } else {
        SpfParameters::mail_from(env.ip, env.helo, hostname, env.mail_from)
    }
}

/// Whether the EHLO name resolves to the client: a comment for the Authentication-Results
/// header, since no registered method covers it. Recorded for downstream, never enforced.
async fn helo_matches(dns: &Dns, helo: &str, ip: IpAddr) -> String {
    let literal = helo
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map(|h| h.strip_prefix("IPv6:").unwrap_or(h));
    if let Some(lit) = literal {
        return match lit.parse::<IpAddr>() {
            Ok(a) if a == ip => "helo is the client's address literal".into(),
            _ => "helo is another address literal".into(),
        };
    }
    let cache = dns.records.as_deref();
    let found = match ip {
        IpAddr::V4(v4) => dns
            .auth
            .ipv4_lookup(helo, cache.and_then(DnsCache::ipv4))
            .await
            .map(|r| r.records.contains(&v4)),
        IpAddr::V6(v6) => dns
            .auth
            .ipv6_lookup(helo, cache.and_then(DnsCache::ipv6))
            .await
            .map(|r| r.records.contains(&v6)),
    };
    match found {
        Ok(true) => "helo name resolves to the client".into(),
        Ok(false) => "helo name resolves elsewhere".into(),
        Err(_) => "helo name doesn't resolve".into(),
    }
}

impl Verify for Dns {
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>> {
        Box::pin(async move {
            let params = spf_params(&env, &self.hostname);
            let out = self.auth.verify_spf(self.params(params)).await;
            let clause = AuthenticationResults::new(&self.hostname)
                .with_spf_result(&out, &params)
                .to_string();
            let clause = clause
                .split_once(';')
                .map_or(String::new(), |(_, r)| r.trim().to_owned());
            Spf {
                result: spf_name(out.result()),
                domain: out.domain().to_owned(),
                clause,
                raw: Some(Arc::new(out)),
            }
        })
    }

    fn tlsa<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<crate::dane::Tlsa>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            use mail_auth::hickory_resolver::proto::rr::{RData, RecordType};
            // The fixed records hold no TLSA: NXDOMAIN, which DANE reads as none.
            if self.records.is_some() {
                return Ok(Vec::new());
            }
            match self.auth.resolver().lookup(name, RecordType::TLSA).await {
                Ok(l) => Ok(l
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::TLSA(t) => Some(crate::dane::Tlsa {
                            usage: t.cert_usage.into(),
                            selector: t.selector.into(),
                            matching: t.matching.into(),
                            data: t.cert_data.clone(),
                        }),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.is_no_records_found() => Ok(Vec::new()),
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn verify<'a>(
        &'a self,
        env: Envelope<'a>,
        spf: &'a Spf,
        message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>> {
        Box::pin(async move {
            let Ok(streamed) = message.0.finish() else {
                return Verdict {
                    header: format!(
                        "{}; dkim=none; dmarc=none (no header section)",
                        self.hostname
                    ),
                    ..Verdict::default()
                };
            };
            let msg = streamed.message();
            let (iprev, helo_note) = tokio::join!(
                self.auth.verify_iprev(self.params(env.ip)),
                helo_matches(self, env.helo, env.ip)
            );
            let dkim = self.auth.verify_dkim(self.params(&msg)).await;
            let arc = self.auth.verify_arc(self.params(&msg)).await;
            let mail_from_domain = env.mail_from.rsplit_once('@').map_or(env.helo, |(_, d)| d);
            let spf_out = match &spf.raw {
                Some(raw) => (**raw).clone(),
                None => {
                    self.auth
                        .verify_spf(self.params(spf_params(&env, &self.hostname)))
                        .await
                }
            };
            let dmarc = self
                .auth
                .verify_dmarc(self.params(mail_from_dmarc_params(
                    &msg,
                    &dkim,
                    mail_from_domain,
                    &spf_out,
                )))
                .await;
            let header = AuthenticationResults::new(&self.hostname)
                .with_dkim_results(&dkim, msg.first_from_address())
                .with_arc_result(&arc, env.ip)
                .with_dmarc_result(&dmarc)
                .with_iprev_result(&iprev, env.ip)
                .to_string();
            // The note goes after the authserv-id, where it reads as a comment on the whole
            // header: at the end it would read as iprev's reason, which is about the PTR instead.
            let header = format!(
                "{} ({helo_note}){}",
                self.hostname,
                header
                    .strip_prefix(self.hostname.as_str())
                    .unwrap_or(&header)
            );
            let header = if spf.clause.is_empty() {
                header
            } else {
                format!("{header}; {}", spf.clause)
            };
            let dkim_pass = dkim
                .iter()
                .filter(|o| *o.result() == DkimResult::Pass)
                .filter_map(|o| o.signature().map(|s| s.d.to_ascii_lowercase()))
                .collect();
            let mut results: Vec<(&'static str, &'static str)> = dkim
                .iter()
                .map(|o| ("dkim", dkim_name(o.result())))
                .collect();
            if dkim.is_empty() {
                results.push(("dkim", "none"));
            }
            results.push(("dmarc", dmarc_name(&dmarc.result())));
            results.push(("arc", arc_name(arc.result())));
            results.push(("iprev", iprev_name(&iprev.result)));
            let dmarc_reject = matches!(dmarc.result(), DmarcResult::Fail(_))
                && dmarc.policy() == mail_auth::dmarc::Policy::Reject;
            Verdict {
                dkim_pass,
                dmarc_reject,
                header,
                results,
            }
        })
    }
}

fn mail_from_dmarc_params<'x>(
    msg: &'x mail_auth::AuthenticatedMessage<'x>,
    dkim: &'x [mail_auth::DkimOutput<'x>],
    mail_from_domain: &'x str,
    spf: &'x mail_auth::SpfOutput,
) -> mail_auth::dmarc::verify::DmarcParameters<'x> {
    mail_auth::dmarc::verify::DmarcParameters::new(msg, dkim, mail_from_domain, spf)
}

/// Checks that pass nothing: for tests and for a queue started with `--no-dns` (never in
/// production; handoff aliases then refuse everything).
#[derive(Clone, Debug, Default)]
pub struct Offline {
    /// SPF result to report.
    pub spf: Option<Spf>,
    /// DKIM domains to report as passing.
    pub dkim_pass: Vec<String>,
    /// Report a DMARC reject.
    pub dmarc_reject: bool,
}

impl Verify for Offline {
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>> {
        let domain = env
            .mail_from
            .rsplit_once('@')
            .map_or(env.helo, |(_, d)| d)
            .to_owned();
        let out = self.spf.clone().unwrap_or(Spf {
            result: "none",
            domain,
            clause: "spf=none".into(),
            raw: None,
        });
        Box::pin(async move { out })
    }

    fn verify<'a>(
        &'a self,
        _env: Envelope<'a>,
        spf: &'a Spf,
        _message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>> {
        let v = Verdict {
            dkim_pass: self.dkim_pass.clone(),
            dmarc_reject: self.dmarc_reject,
            header: format!("offline; {}", spf.clause),
            results: vec![(
                "dkim",
                if self.dkim_pass.is_empty() {
                    "none"
                } else {
                    "pass"
                },
            )],
        };
        Box::pin(async move { v })
    }
}

/// DNS answered from a fixed set of TXT records, for [`Dns::fixed`].
#[cfg(feature = "fuzzing")]
mod fixed {
    use std::borrow::Borrow;
    use std::collections::HashMap;
    use std::hash::Hash;

    use mail_auth::dns::TxtRecordParser;
    use mail_auth::hickory_resolver::proto::op::ResponseCode;
    use mail_auth::{DnsCache, Negative, RecordSet, ResolverCache, TxtRecord};

    const NXDOMAIN: Negative = Negative {
        code: ResponseCode::NXDomain,
    };

    /// The fixed TXT records; a name they don't hold is NXDOMAIN.
    pub struct Txt(HashMap<Box<str>, TxtRecord>);

    impl ResolverCache<Box<str>, TxtRecord> for Txt {
        fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            Some(
                self.0
                    .get(name)
                    .cloned()
                    .unwrap_or(TxtRecord::Error(NXDOMAIN.into())),
            )
        }

        fn remove<Q>(&self, _: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: Box<str>, _: TxtRecord, _: std::time::Instant) {}
    }

    /// Every MX, A, AAAA and PTR name is NXDOMAIN.
    pub struct Nxdomain;

    impl<K, V> ResolverCache<K, Result<RecordSet<V>, Negative>> for Nxdomain {
        fn get<Q>(&self, _: &Q) -> Option<Result<RecordSet<V>, Negative>>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            Some(Err(NXDOMAIN))
        }

        fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<V>, Negative>>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: K, _: Result<RecordSet<V>, Negative>, _: std::time::Instant) {}
    }

    /// Answers every lookup mail-auth makes from its cache, so none reaches the resolver.
    pub struct Records {
        txt: Txt,
        nx: Nxdomain,
    }

    impl Records {
        pub fn new(txt: &[(&str, &str)]) -> Self {
            let txt = txt
                .iter()
                .map(|&(name, record)| {
                    let raw = [record.as_bytes().to_vec()];
                    let parsed: TxtRecord = if name.contains("._domainkey.") {
                        mail_auth::dkim::DomainKey::parse_records(&raw).into()
                    } else if name.starts_with("_dmarc.") {
                        mail_auth::dmarc::DmarcRecord::parse_records(&raw).into()
                    } else {
                        mail_auth::spf::SpfRecord::parse_records(&raw).into()
                    };
                    // mail-auth looks names up lowercased and fully qualified.
                    let fqdn = format!("{}.", name.trim_end_matches('.').to_ascii_lowercase());
                    (fqdn.into_boxed_str(), parsed)
                })
                .collect();
            Self {
                txt: Txt(txt),
                nx: Nxdomain,
            }
        }
    }

    impl DnsCache for Records {
        type Txt = Txt;
        type Mx = Nxdomain;
        type Ipv4 = Nxdomain;
        type Ipv6 = Nxdomain;
        type Ptr = Nxdomain;

        fn txt(&self) -> Option<&Txt> {
            Some(&self.txt)
        }
        fn mx(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ipv4(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ipv6(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ptr(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomains_are_within() {
        assert!(domain_within("mail.duck.com", "duck.com"));
        assert!(domain_within("Duck.com.", "duck.com"));
        assert!(!domain_within("notduck.com", "duck.com"));
        assert!(!domain_within("duck.com.evil", "duck.com"));
    }

    /// RFC 8463's ed25519 example, signed by `brisbane._domainkey.football.example.com`.
    #[cfg(feature = "fuzzing")]
    const RFC8463: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r
 d=football.example.com; i=@football.example.com;\r
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r
 subject : date : message-id : from : subject : date;\r
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r
From: Joe SixPack <joe@football.example.com>\r
To: Suzie Q <suzie@shopping.example.net>\r
Subject: Is dinner ready?\r
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r
Message-ID: <20030712040037.46341.5F8J@football.example.com>\r
\r
Hi.\r
\r
We lost the game.  Are you hungry yet?\r
\r
Joe.\r
";

    #[cfg(feature = "fuzzing")]
    async fn fixed_verdict(message: &str) -> Verdict {
        let dns = Dns::fixed(
            "mx.example.org",
            &[
                (
                    "brisbane._domainkey.football.example.com",
                    "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
                ),
                ("_dmarc.football.example.com", "v=DMARC1; p=reject"),
            ],
        );
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "mail.football.example.com",
            mail_from: "joe@football.example.com",
        };
        let spf = dns.spf(env.clone()).await;
        let mut acc = Accumulator::new();
        acc.write(message.as_bytes());
        dns.verify(env, &spf, acc).await
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn fixed_records_answer_dkim_and_dmarc() {
        let v = fixed_verdict(RFC8463).await;
        assert_eq!(v.dkim_pass, ["football.example.com"]);
        assert!(!v.dmarc_reject);

        let forged = RFC8463.replace("We lost", "We won");
        let v = fixed_verdict(&forged).await;
        assert_eq!(v.dkim_pass, Vec::<String>::new());
        assert!(v.dmarc_reject, "{}", v.header);
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn fixed_records_answer_tlsa_with_none() {
        let dns = Dns::fixed("mx.example.org", &[]);
        assert_eq!(
            dns.tlsa("_25._tcp.mx.football.example.com.").await,
            Ok(Vec::new())
        );
    }

    /// A forwarder whose HELO name refuses every sender, sending from a domain that lists it.
    #[cfg(feature = "fuzzing")]
    fn forwarder() -> Dns {
        Dns::fixed(
            "mx.example.org",
            &[
                ("out.fwd.example", "v=spf1 -all"),
                ("fwd.example", "v=spf1 ip4:192.0.2.0/24 -all"),
            ],
        )
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn spf_checks_mail_from_not_helo() {
        let dns = forwarder();
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "out.fwd.example",
            mail_from: "bounce@fwd.example",
        };
        let spf = dns.spf(env).await;
        assert_eq!(spf.result, "pass", "{}", spf.clause);
        assert_eq!(spf.domain, "fwd.example");
        assert!(spf.passes_for("fwd.example"));
        assert!(
            spf.clause.contains("smtp.mailfrom=bounce@fwd.example"),
            "{}",
            spf.clause
        );
        assert!(!spf.clause.contains("smtp.helo"), "{}", spf.clause);
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn spf_checks_helo_for_the_null_sender() {
        let dns = forwarder();
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "out.fwd.example",
            mail_from: "",
        };
        let spf = dns.spf(env).await;
        assert_eq!(spf.result, "fail", "{}", spf.clause);
        assert_eq!(spf.domain, "out.fwd.example");
        assert!(
            spf.clause.contains("smtp.helo=out.fwd.example"),
            "{}",
            spf.clause
        );
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn helo_note_is_not_read_as_iprevs_reason() {
        let v = fixed_verdict(RFC8463).await;
        assert!(
            v.header
                .starts_with("mx.example.org (helo name doesn't resolve);"),
            "{}",
            v.header
        );
        let iprev = v.header.split(';').find(|r| r.contains("iprev=")).unwrap();
        assert!(!iprev.contains("helo"), "{iprev}");
    }
}
