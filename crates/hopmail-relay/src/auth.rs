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
use mail_auth::{AuthenticationResults, DkimResult, DmarcResult, MessageAuthenticator, SpfResult};

/// SPF's verdict on a session's HELO and MAIL FROM.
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
    /// SPF for HELO and MAIL FROM.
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

/// The real checks, over DNS.
pub struct Dns {
    auth: Arc<MessageAuthenticator>,
    hostname: String,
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
        })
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

/// Whether the EHLO name resolves to the client: a comment for the Authentication-Results
/// header, since no registered method covers it. Recorded for downstream, never enforced.
async fn helo_matches(auth: &MessageAuthenticator, helo: &str, ip: IpAddr) -> String {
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
    let none = None::<&mail_auth::NoCache>;
    let found = match ip {
        IpAddr::V4(v4) => auth
            .ipv4_lookup(helo, none)
            .await
            .map(|r| r.records.contains(&v4)),
        IpAddr::V6(v6) => auth
            .ipv6_lookup(helo, none)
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
            let params =
                SpfParameters::helo_and_mail_from(env.ip, env.helo, &self.hostname, env.mail_from);
            let out = self.auth.verify_spf(params).await;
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
                self.auth.verify_iprev(env.ip),
                helo_matches(&self.auth, env.helo, env.ip)
            );
            let dkim = self.auth.verify_dkim(&msg).await;
            let arc = self.auth.verify_arc(&msg).await;
            let mail_from_domain = env.mail_from.rsplit_once('@').map_or(env.helo, |(_, d)| d);
            let spf_out = match &spf.raw {
                Some(raw) => (**raw).clone(),
                None => {
                    self.auth
                        .verify_spf(SpfParameters::helo_and_mail_from(
                            env.ip,
                            env.helo,
                            &self.hostname,
                            env.mail_from,
                        ))
                        .await
                }
            };
            let dmarc = self
                .auth
                .verify_dmarc(mail_from_dmarc_params(
                    &msg,
                    &dkim,
                    mail_from_domain,
                    &spf_out,
                ))
                .await;
            let header = AuthenticationResults::new(&self.hostname)
                .with_dkim_results(&dkim, msg.first_from_address())
                .with_arc_result(&arc, env.ip)
                .with_dmarc_result(&dmarc)
                .with_iprev_result(&iprev, env.ip)
                .to_string();
            let header = format!("{header} ({helo_note})");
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
}
