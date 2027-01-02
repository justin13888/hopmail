//! `/etc/hopmail/server.toml`: `[log]`, `[telemetry]` and `[server]`.
//!
//! Every key is described in docs/operate/configuration.md. The file is read key by key rather
//! than all at once, so that everything wrong with it is reported together (CFG.5).

mod read;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use hopmail_core::config::{LogConfig, TelemetryConfig};
use hopmail_core::units::ByteSize;
use serde::{Deserialize, Serialize};

use self::read::Reader;
use crate::{sandbox, tls};

/// The whole file.
#[derive(Clone, Debug)]
pub struct Config {
    /// Logging.
    pub log: LogConfig,
    /// Metrics and health.
    pub telemetry: TelemetryConfig,
    /// The name clients connect to.
    pub hostname: String,
    /// The domains accounts here have addresses in.
    pub domains: Vec<String>,
    /// Where everything is kept.
    pub volume: PathBuf,
    /// The key that opens it, which is never on it (KEY.1).
    pub root_key: PathBuf,
    /// The socket of the administrator's commands.
    pub control: PathBuf,
    /// The largest message taken, in or out.
    pub max_message_size: ByteSize,
    /// Connections each front end keeps open at most.
    pub max_connections: u32,
    /// LMTP, if it runs here.
    pub lmtp: Option<Lmtp>,
    /// IMAP, if it runs here.
    pub imap: Option<Listener>,
    /// JMAP, if it runs here.
    pub jmap: Option<Listener>,
}

/// A certificate and its key, by file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertFiles {
    /// PEM, the leaf first.
    pub cert: PathBuf,
    /// PEM.
    pub key: PathBuf,
}

/// A front end that clients connect to.
#[derive(Clone, Debug)]
pub struct Listener {
    /// Where.
    pub listen: SocketAddr,
    /// With which certificate.
    pub tls: CertFiles,
}

/// The LMTP front end.
#[derive(Clone, Debug)]
pub struct Lmtp {
    /// Where, and with which certificate.
    pub listener: Listener,
    /// The CAs whose certificates peers present.
    pub service_ca: PathBuf,
    /// Who may deliver.
    pub peers: Vec<Peer>,
}

/// Who may deliver by LMTP, by the name in its certificate (INB.20).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// A DNS name, in lower case.
    pub name: String,
    /// What it may do.
    pub role: PeerRole,
}

/// What a peer may do (INB.30 to INB.32).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerRole {
    /// An inbound edge: deliver mail, and have its results believed once its check has passed.
    Edge,
    /// The drain: the same, and mark mail as junk.
    Drain,
    /// The outbound MTA: deliver delivery reports.
    Mta,
}

/// Something wrong with the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The key it's about. Empty if it's about the file.
    pub key: String,
    /// What's wrong.
    pub what: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.key.is_empty() {
            f.write_str(&self.what)
        } else {
            write!(f, "{}: {}", self.key, self.what)
        }
    }
}

/// Everything wrong with the file.
#[derive(Debug)]
pub struct Problems(pub Vec<Problem>);

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, problem) in self.0.iter().enumerate() {
            write!(f, "{}{problem}", if i == 0 { "" } else { "\n" })?;
        }
        Ok(())
    }
}

impl std::error::Error for Problems {}

/// A process of the server runs in `/`, not where the command was given.
const WHOLE: &str = "write the whole path, from `/`";

const ANY: std::net::IpAddr = std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED);

impl Config {
    /// Reads a file, and checks the files it names but for the keys of the store, which only the
    /// store reads (ARC.10).
    pub fn load(path: &Path) -> Result<Self, Problems> {
        Self::open(path, true)
    }

    /// Reads a file, without looking at any it names. That's enough for what needs no certificate:
    /// the first start, which may come before there is one, and an administrator's commands.
    pub fn load_alone(path: &Path) -> Result<Self, Problems> {
        Self::open(path, false)
    }

    fn open(path: &Path, files: bool) -> Result<Self, Problems> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            Problems(vec![Problem {
                key: String::new(),
                what: format!("reading {}: {e}", path.display()),
            }])
        })?;
        Self::read(&text, files)
    }

    /// Reads the text of one, without looking at any file it names.
    pub fn parse(text: &str) -> Result<Self, Problems> {
        Self::read(text, false)
    }

    fn read(text: &str, files: bool) -> Result<Self, Problems> {
        let mut problems = Vec::new();
        let config = read_all(text, files, &mut problems);
        match config {
            Some(config) if problems.is_empty() => Ok(config),
            _ => Err(Problems(problems)),
        }
    }

    /// Whether an address may belong to an account here.
    pub fn is_ours(&self, domain: &str) -> bool {
        let domain = domain.to_lowercase();
        self.domains.contains(&domain)
    }

    /// The peer with this name.
    pub fn peer(&self, name: &str) -> Option<&Peer> {
        let name = name.to_lowercase();
        self.lmtp.as_ref()?.peers.iter().find(|p| p.name == name)
    }
}

fn read_all(text: &str, files: bool, problems: &mut Vec<Problem>) -> Option<Config> {
    let table = match toml::from_str::<toml::Table>(text) {
        Ok(table) => table,
        Err(e) => {
            problems.push(Problem {
                key: String::new(),
                what: e.to_string().trim_end().to_owned(),
            });
            return None;
        }
    };
    let mut top = Reader::new(String::new(), table, problems);
    let log: LogConfig = top.defaults("log");
    let telemetry: TelemetryConfig = top.defaults("telemetry");
    if top.take_raw("sandbox").is_some() {
        top.wrong(
            "sandbox",
            "hopmail-server's sandbox has no settings and can't be turned off (CFG.1)",
        );
    }
    if let Err(e) = hopmail_core::telemetry::filter(&log, 0) {
        top.wrong("log", &e);
    }
    if telemetry.otlp_endpoint.is_some() || telemetry.otlp_sample_ratio.is_some() {
        top.wrong(
            "telemetry.otlp_endpoint",
            "hopmail-server can't send traces yet: none of its processes may open a connection",
        );
    }
    let server = top.need_table("server");
    top.finish();
    let mut server = Reader::new("server".into(), server?, problems);

    let hostname = server.need::<String>("hostname").map(|h| h.to_lowercase());
    if hostname.as_ref().is_some_and(|h| !is_host_name(h)) {
        server.wrong("hostname", "not a host name");
    }
    let domains = server.need::<Vec<String>>("domains").map(|all| {
        let all: Vec<_> = all.iter().map(|d| d.to_lowercase()).collect();
        if all.is_empty() {
            server.wrong("domains", "name at least one");
        }
        for (i, domain) in all.iter().enumerate() {
            if !is_host_name(domain) {
                server.wrong("domains", &format!("`{domain}` isn't a domain"));
            } else if all[..i].contains(domain) {
                server.wrong("domains", &format!("`{domain}` is there twice"));
            }
        }
        all
    });
    let volume = server.need::<PathBuf>("volume");
    let root_key = server.need::<PathBuf>("root_key");
    let control = server.or("control", PathBuf::from("/run/hopmail/server.sock"));
    for (key, path) in [
        ("volume", volume.as_ref()),
        ("root_key", root_key.as_ref()),
        ("control", control.as_ref()),
    ] {
        if path.is_some_and(|p| !p.is_absolute()) {
            server.wrong(key, WHOLE);
        }
    }
    if let Some(volume) = &volume {
        if root_key.as_ref().is_some_and(|k| is_inside(k, volume)) {
            server.wrong(
                "root_key",
                "it's on the volume: a copy of the disk would open itself (KEY.1)",
            );
        }
        if control.as_ref().is_some_and(|c| is_inside(c, volume)) {
            server.wrong("control", "only the store may touch the volume (ARC.10)");
        }
    }
    let max_message_size = server.or("max_message_size", ByteSize(50 << 20));
    if max_message_size.is_some_and(|s| !(1 << 20..=1 << 30).contains(&s.bytes())) {
        server.wrong("max_message_size", "between 1MiB and 1GiB");
    }
    let max_connections = server.or("max_connections", 1024);
    if max_connections.is_some_and(|n: u32| !(1..=10_000).contains(&n)) {
        server.wrong("max_connections", "between 1 and 10000");
    }
    let service_ca = server.take::<PathBuf>("service_ca");
    if service_ca.as_ref().is_some_and(|ca| !ca.is_absolute()) {
        server.wrong("service_ca", WHOLE);
    } else if let (true, Some(ca)) = (files, &service_ca)
        && let Err(e) = tls::check_bundle(ca)
    {
        server.wrong("service_ca", &e.to_string());
    }

    let own_tls = server.table("tls").map(|table| {
        let mut reader = server.inside("tls", table);
        cert_files(reader.take("cert"), reader.take("key"), reader)
    });
    let own_tls_given = own_tls.is_some();
    let own_tls = own_tls.flatten();
    let secret = (volume.as_deref(), root_key.as_deref());
    if let Some(ca) = service_ca.as_ref().filter(|ca| ca.is_absolute())
        && let Some(e) = shows_secrets([ca], secret)
    {
        server.wrong("service_ca", &e);
    }
    if let Some(tls) = &own_tls
        && let Some(e) = shows_secrets([&tls.cert, &tls.key], secret)
    {
        server.wrong("tls", &e);
    }
    if let (true, Some(tls), Some(name)) = (files, &own_tls, &hostname)
        && let Err(e) = tls::check_certificate(tls, name)
    {
        server.wrong("tls", &e.to_string());
    }

    let mut addresses = BTreeSet::new();
    if let Some(ops) = telemetry.listen {
        addresses.insert(ops);
    }
    let mut front = |server: &mut Reader<'_>, key: &'static str, port: u16| {
        let table = server.table(key)?;
        let mut reader = server.inside(key, table);
        let listen = reader.or("listen", SocketAddr::new(ANY, port));
        reader.finish();
        if !own_tls_given {
            server.wrong("tls", &format!("`{key}` needs a certificate"));
        }
        let listen = listen?;
        if listen.port() != 0 && !addresses.insert(listen) {
            server.wrong(key, &format!("{listen} is taken by another listener"));
        }
        own_tls.clone().map(|tls| Listener { listen, tls })
    };
    let has_lmtp = server.has("lmtp");
    if !["imap", "jmap", "lmtp"].iter().any(|k| server.has(k)) {
        server.wrong(
            "imap",
            "nothing would run: give at least one of `imap`, `jmap` and `lmtp`",
        );
    }
    let imap = front(&mut server, "imap", 993);
    let jmap = front(&mut server, "jmap", 443);
    let lmtp = server.table("lmtp").and_then(|table| {
        let mut reader = server.inside("lmtp", table);
        let listen = reader.or("listen", SocketAddr::new(ANY, 24));
        let tls = reader.table("tls").map(|table| {
            let mut reader = reader.inside("tls", table);
            cert_files(reader.take("cert"), reader.take("key"), reader)
        });
        let given = tls.is_some();
        let tls = tls.flatten();
        if let (true, Some(tls)) = (files, &tls)
            && let Err(e) = tls::check_pair(tls)
        {
            reader.wrong("tls", &e.to_string());
        }
        if let Some(tls) = &tls
            && let Some(e) = shows_secrets([&tls.cert, &tls.key], secret)
        {
            reader.wrong("tls", &e);
        }
        let peers = peers(&mut reader);
        reader.finish();
        if service_ca.is_none() {
            server.need::<PathBuf>("service_ca");
        }
        if !given && !own_tls_given {
            server.wrong("tls", "`lmtp` needs a certificate, here or its own");
        }
        let listen = listen?;
        if listen.port() != 0 && !addresses.insert(listen) {
            server.wrong("lmtp", &format!("{listen} is taken by another listener"));
        }
        Some(Lmtp {
            listener: Listener {
                listen,
                tls: if given { tls? } else { own_tls.clone()? },
            },
            service_ca: service_ca.clone()?,
            peers: peers?,
        })
    });
    if service_ca.is_some() && !has_lmtp {
        server.wrong("service_ca", "only `lmtp` uses it, and there's none");
    }
    server.finish();

    Some(Config {
        log,
        telemetry,
        hostname: hostname?,
        domains: domains?,
        volume: volume?,
        root_key: root_key?,
        control: control?,
        max_message_size: max_message_size?,
        max_connections: max_connections?,
        lmtp,
        imap,
        jmap,
    })
}

fn cert_files(
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    mut reader: Reader<'_>,
) -> Option<CertFiles> {
    for (name, path) in [("cert", &cert), ("key", &key)] {
        match path {
            None if !reader.is_wrong(name) => reader.wrong(name, "required"),
            Some(path) if !path.is_absolute() => reader.wrong(name, WHOLE),
            _ => {}
        }
    }
    reader.finish();
    Some(CertFiles {
        cert: cert.filter(|p| p.is_absolute())?,
        key: key.filter(|p| p.is_absolute())?,
    })
}

fn peers(lmtp: &mut Reader<'_>) -> Option<Vec<Peer>> {
    let Some(tables) = lmtp.take::<Vec<toml::Table>>("peer") else {
        if !lmtp.is_wrong("peer") {
            lmtp.wrong("peer", "required: nobody could deliver without one");
        }
        return None;
    };
    let mut peers: Vec<Peer> = Vec::new();
    for (i, table) in tables.into_iter().enumerate() {
        let mut reader = lmtp.inside(&format!("peer[{i}]"), table);
        let name = reader.need::<String>("name").map(|n| n.to_lowercase());
        let role = reader.need::<PeerRole>("role");
        if let Some(name) = &name {
            if !is_host_name(name) {
                reader.wrong("name", "not a host name, as a certificate would have it");
            } else if peers.iter().any(|p| p.name == *name) {
                reader.wrong("name", &format!("`{name}` is there twice"));
            }
        }
        reader.finish();
        if let (Some(name), Some(role)) = (name, role) {
            peers.push(Peer { name, role });
        }
    }
    Some(peers)
}

/// Why a front end can't be given these files, if it can't. It may read the whole directory of each,
/// and neither the volume nor the root key may be there (ARC.10).
fn shows_secrets<'a>(
    files: impl IntoIterator<Item = &'a PathBuf>,
    (volume, root_key): (Option<&Path>, Option<&Path>),
) -> Option<String> {
    sandbox::directories(files).iter().find_map(|directory| {
        let what = if root_key.is_some_and(|key| is_inside(key, directory)) {
            "the root key"
        } else if volume.is_some_and(|v| is_inside(v, directory) || is_inside(directory, v)) {
            "the volume"
        } else {
            return None;
        };
        let directory = directory.display();
        Some(format!(
            "front ends may read all of {directory}, and {what} is there: keep them apart (ARC.10)"
        ))
    })
}

/// Whether `path` is `directory` or in it. What exists is followed through links.
fn is_inside(path: &Path, directory: &Path) -> bool {
    let real = |p: &Path| {
        for known in p.ancestors() {
            if let Ok(real) = known.canonicalize() {
                return real.join(p.strip_prefix(known).unwrap_or(Path::new("")));
            }
        }
        p.to_owned()
    };
    real(path).starts_with(real(directory))
}

/// Whether `name` is a host name as DNS and certificates have it, in lower case.
pub fn is_host_name(name: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    name.len() <= 253 && name.split('.').all(label)
}

#[cfg(test)]
mod tests {
    use hopmail_core::config::{DrainFile, RelayFile};

    use super::*;

    const EXAMPLE: &str = include_str!("../../../examples/server.toml");
    const SMALL: &str = r#"
        [server]
        hostname = "mail.example.org"
        domains = ["example.org"]
        volume = "/var/lib/hopmail/volume"
        root_key = "/run/secrets/root.key"
        tls = { cert = "/tls/c.pem", key = "/tls/k.pem" }
        imap = {}
    "#;

    fn problems(text: &str) -> Vec<String> {
        let problems = Config::parse(text).expect_err("something is wrong").0;
        problems.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn the_example_is_right() {
        let config = Config::parse(EXAMPLE).unwrap_or_else(|e| panic!("{e}"));
        assert!(config.lmtp.is_some() && config.imap.is_some() && config.jmap.is_some());
        assert_eq!(config.lmtp.unwrap().peers.len(), 3);
    }

    /// INB.31, and the drain finds the server by the name in its certificate.
    #[test]
    fn the_examples_fit_together() {
        const RELAY: &str = include_str!("../../../examples/relay.toml");
        const DRAIN: &str = include_str!("../../../examples/drain.toml");
        let server = Config::parse(EXAMPLE).unwrap();
        let lmtp = server.lmtp.unwrap();
        let drains = lmtp.peers.iter().filter(|p| p.role == PeerRole::Drain);
        let drains: Vec<_> = drains.map(|p| p.name.as_str()).collect();
        let relay = RelayFile::parse(RELAY).unwrap().relay;
        assert_eq!(drains, [relay.hostname]);

        // With the line for hopmail-server in place of the other.
        let lines = DRAIN.lines().filter(|l| !l.starts_with("deliver = "));
        let lines = lines.map(|l| match l.strip_prefix("# deliver = ") {
            Some(_) => &l[2..],
            None => l,
        });
        let drain: Vec<_> = lines.collect();
        let deliver = DrainFile::parse(&drain.join("\n")).unwrap().drain.deliver;
        assert!(deliver.tls && deliver.cert.is_some());
        let at = format!("{}:{}", server.hostname, lmtp.listener.listen.port());
        assert_eq!(deliver.lmtp, Some(at));
    }

    /// CFG.3.
    #[test]
    fn little_has_to_be_said() {
        let config = Config::parse(SMALL).unwrap();
        assert_eq!(config.imap.unwrap().listen.to_string(), "[::]:993");
        assert_eq!(config.control, Path::new("/run/hopmail/server.sock"));
        assert_eq!(config.max_message_size, ByteSize(50 << 20));
        assert_eq!(config.telemetry.listen, None);
        assert!(config.jmap.is_none() && config.lmtp.is_none());
    }

    /// CFG.2, CFG.5.
    #[test]
    fn everything_wrong_is_reported_at_once() {
        let found = problems(
            r#"
            colour = "red"
            [log]
            level = "info"
            colour = "json"
            format = "xml"
            [telemetry]
            listen = 9090
            otlp_endpoint = "http://collector:4318"
            [sandbox]
            enabled = false
            [server]
            hostname = "mail example"
            domains = ["example.org", "Example.org", "a_b"]
            volume = "var"
            max_message_size = "25 apples"
            max_connections = 0
            max_clients = 5
            imap = { listen = "[::]:993", port = 1 }
            jmap = { listen = "[::]:993" }
            [[server.lmtp.peer]]
            name = "drain.example.org"
            role = "boss"
            [[server.lmtp.peer]]
            role = "edge"
            "#,
        );
        for expected in [
            "colour: no such setting",
            "log.colour: ",
            "log.format: ",
            "telemetry.listen: ",
            "telemetry.otlp_endpoint: ",
            "sandbox: hopmail-server's sandbox has no settings",
            "server.hostname: not a host name",
            "server.domains: `example.org` is there twice",
            "server.domains: `a_b` isn't a domain",
            "server.volume: write the whole path",
            "server.root_key: required",
            "server.max_message_size: ",
            "server.max_connections: between",
            "server.max_clients: no such setting",
            "server.service_ca: required",
            "server.tls: `imap` needs a certificate",
            "server.imap.port: no such setting",
            "server.jmap: [::]:993 is taken",
            "server.lmtp.peer[0].role: ",
            "server.lmtp.peer[1].name: required",
        ] {
            let n = found.iter().filter(|p| p.starts_with(expected)).count();
            assert_eq!(n, 1, "{expected} in {found:#?}");
        }
    }

    #[test]
    fn a_file_that_is_no_toml_says_where() {
        let found = problems("[server\nhostname = 1");
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("line 1"), "{found:?}");
        assert_eq!(problems(""), ["server: required"]);
    }

    #[test]
    fn something_has_to_run() {
        let found = problems(&SMALL.replace("imap = {}", ""));
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("nothing would run"), "{found:?}");
    }

    /// KEY.1, through links too.
    #[test]
    fn the_root_key_cannot_be_on_the_volume() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("volume");
        std::fs::create_dir(&volume).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&volume, &link).unwrap();
        let other = dir.path().join("volume-keys/root.key");
        for (key, fine) in [
            (volume.join("root.key"), false),
            (volume.join("not/there/root.key"), false),
            (link.join("root.key"), false),
            (other, true),
        ] {
            let text = SMALL
                .replace("/var/lib/hopmail/volume", volume.to_str().unwrap())
                .replace("/run/secrets/root.key", key.to_str().unwrap());
            let found = Config::parse(&text).map_err(|e| e.to_string());
            assert_eq!(found.is_ok(), fine, "{key:?}: {found:?}");
        }
    }

    /// ARC.10, through links too.
    #[test]
    fn a_front_end_cannot_be_given_the_root_key_or_the_volume() {
        let dir = tempfile::tempdir().unwrap();
        for made in ["keys", "tls", "live", "volume/tls"] {
            std::fs::create_dir_all(dir.path().join(made)).unwrap();
        }
        std::fs::write(dir.path().join("keys/c.pem"), "").unwrap();
        let link = dir.path().join("live/c.pem");
        std::os::unix::fs::symlink("../keys/c.pem", link).unwrap();
        for (cert, fine) in [
            ("tls/c.pem", true),
            ("keys/c.pem", false),
            ("c.pem", false),
            ("live/c.pem", false),
            ("volume/tls/c.pem", false),
        ] {
            let at = |path: &str| dir.path().join(path).display().to_string();
            let base = SMALL
                .replace("/var/lib/hopmail/volume", &at("volume"))
                .replace("/run/secrets/root.key", &at("keys/root.key"));
            let lmtp = "peer = [{ name = \"mx.example.org\", role = \"edge\" }]";
            let (cert, other) = (at(cert), at("tls/other.pem"));
            for (key, text) in [
                ("server.tls", base.replace("/tls/c.pem", &cert)),
                ("server.tls", base.replace("/tls/k.pem", &cert)),
                (
                    "server.service_ca",
                    format!("{base}\nservice_ca = \"{cert}\"\nlmtp = {{ {lmtp} }}"),
                ),
                (
                    "server.lmtp.tls",
                    format!(
                        "{base}\nservice_ca = \"{other}\"\nlmtp = {{ {lmtp}, tls = {{ cert = \"{cert}\", key = \"{other}\" }} }}"
                    ),
                ),
            ] {
                if fine {
                    assert!(Config::parse(&text).is_ok(), "{key} {cert}");
                    continue;
                }
                let found = problems(&text);
                assert_eq!(found.len(), 1, "{key} {cert}: {found:?}");
                assert!(
                    found[0].starts_with(&format!("{key}: front ends")),
                    "{found:?}"
                );
            }
        }
    }

    #[test]
    fn a_path_is_a_whole_one() {
        let text = SMALL.replace("/tls/c.pem", "c.pem").replace("/tls/k", "k");
        let text = format!(
            "{text}\nservice_ca = \"ca.pem\"\nlmtp = {{ peer = [], tls = {{ cert = \"a\", key = \"b\" }} }}"
        );
        let found = problems(&text);
        for key in [
            "service_ca",
            "tls.cert",
            "tls.key",
            "lmtp.tls.cert",
            "lmtp.tls.key",
        ] {
            let expected = format!("server.{key}: {WHOLE}");
            assert!(found.contains(&expected), "{expected} in {found:#?}");
        }
        assert_eq!(found.len(), 5, "{found:#?}");
    }

    #[test]
    fn a_service_ca_needs_lmtp_and_lmtp_a_service_ca() {
        let text = format!("{SMALL}\nservice_ca = \"/ca/ca.pem\"");
        assert!(problems(&text)[0].starts_with("server.service_ca: only `lmtp` uses it"));
        let text = format!("{SMALL}\nlmtp = {{ peer = [] }}");
        assert_eq!(problems(&text), ["server.service_ca: required"]);
    }

    #[test]
    fn host_names() {
        for good in ["example.org", "a", "xn--bcher-kva.example", "1.2"] {
            assert!(is_host_name(good), "{good}");
        }
        for bad in ["", ".", "a.", "-a.b", "a-.b", "A.b", "a b", "*.a", "a_b"] {
            assert!(!is_host_name(bad), "{bad}");
        }
        assert!(!is_host_name(&"a".repeat(64)));
    }
}
