//! The end of DATA: a message streamed through `Accumulator` and checked by `Dns::verify`, which
//! parses its header section and its DKIM, ARC and DMARC. DNS is a fixed set of records: a
//! DKIM key and DMARC policy for each envelope domain below, and SPF for one of them.
//!
//! The first byte picks the envelope and whether the message follows RFC 8463's signed header
//! section (so a body, or a header added after it, still meets a key that verifies); the second
//! sets the chunk size the message streams in.
#![no_main]

use std::sync::OnceLock;

use hopmail_relay::auth::{Accumulator, Dns, Envelope, Verify};
use libfuzzer_sys::fuzz_target;

/// RFC 8463's ed25519 example, headers only, signed by `brisbane._domainkey.football.example.com`.
const SIGNED: &[u8] = b"DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r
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
";

/// (client, HELO, MAIL FROM).
const ENVELOPES: [(&str, &str, &str); 4] = [
    (
        "192.0.2.1",
        "mail.football.example.com",
        "joe@football.example.com",
    ),
    ("192.0.2.1", "mx.example.org", "someone@example.org"),
    ("2001:db8::1", "[IPv6:2001:db8::1]", ""),
    (
        "198.51.100.7",
        "elsewhere.example",
        "bounce@sub.example.org",
    ),
];

struct World {
    rt: tokio::runtime::Runtime,
    dns: Dns,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| World {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        dns: Dns::fixed(
            "mx.example.net",
            &[
                (
                    "brisbane._domainkey.football.example.com",
                    "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
                ),
                (
                    "test._domainkey.football.example.com",
                    "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
                ),
                (
                    "_dmarc.football.example.com",
                    "v=DMARC1; p=reject; rua=mailto:dmarc@football.example.com",
                ),
                (
                    "_dmarc.example.org",
                    "v=DMARC1; p=quarantine; sp=reject; adkim=s; aspf=r; pct=50",
                ),
                ("example.org", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"),
            ],
        ),
    })
}

fuzz_target!(|data: &[u8]| {
    let [mode, chunk, message @ ..] = data else {
        return;
    };
    let (ip, helo, mail_from) = ENVELOPES[usize::from(mode & 3)];
    let env = Envelope {
        ip: ip.parse().unwrap(),
        helo,
        mail_from,
    };
    let mut acc = Accumulator::new();
    let chunk = usize::from(*chunk).max(1);
    if mode & 4 != 0 {
        for piece in SIGNED.chunks(chunk) {
            acc.write(piece);
        }
    }
    for piece in message.chunks(chunk) {
        acc.write(piece);
    }
    let w = world();
    w.rt.block_on(async {
        let spf = w.dns.spf(env.clone()).await;
        w.dns.verify(env, &spf, acc).await;
    });
});
