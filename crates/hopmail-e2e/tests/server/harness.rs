//! A hopmail-server of real processes, and small clients of it. Everything blocks, and whatever
//! takes more than [`PATIENCE`] fails the test.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hopmail_e2e::harness::free_port;
use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Far more than anything here takes, on a busy machine too.
const PATIENCE: Duration = Duration::from_secs(60);

/// The edge that may deliver, as in its certificate.
pub const EDGE: &str = "mx.example.org";

/// The relay's host name, which is the one in its drain's certificate too.
pub const RELAY: &str = "relay.example.org";

/// The one account's address.
pub const ADA: &str = "ada@example.org";

/// Asks until there's an answer.
pub fn wait_for<T>(what: &str, mut ask: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + PATIENCE;
    loop {
        if let Some(answer) = ask() {
            return answer;
        }
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: rcgen::Certificate,
}

impl Ca {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let issuer = Issuer::new(params, key);
        Self { issuer, cert }
    }

    fn sign(&self, name: &str) -> (rcgen::Certificate, KeyPair) {
        let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        let key = KeyPair::generate().unwrap();
        (params.signed_by(&key, &self.issuer).unwrap(), key)
    }
}

/// A volume, its keys, and what runs on them.
pub struct Server {
    dir: tempfile::TempDir,
    ca: Ca,
    pub service: Ca,
    imap: u16,
    pub jmap: u16,
    lmtp: u16,
    password: String,
    running: Option<Running>,
}

struct Running {
    child: Child,
    log: Arc<Mutex<String>>,
    /// Ends once every process that could write to the log is gone.
    reading: JoinHandle<()>,
}

impl Server {
    /// The config and its certificates, without a volume.
    pub fn without_volume() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (ca, service) = (Ca::new(), Ca::new());
        let (imap, jmap, lmtp) = (free_port(), free_port(), free_port());
        let root = dir.path().display();
        std::fs::create_dir(dir.path().join("tls")).unwrap();
        let (cert, key) = ca.sign("localhost");
        for (name, text) in [
            ("tls.crt", cert.pem()),
            ("tls.key", key.serialize_pem()),
            ("service-ca.crt", service.cert.pem()),
        ] {
            std::fs::write(dir.path().join("tls").join(name), text).unwrap();
        }
        let config = format!(
            r#"
[server]
hostname = "localhost"
domains = ["example.org"]
volume = "{root}/volume"
root_key = "{root}/keys/root.key"
control = "{root}/run/server.sock"
tls = {{ cert = "{root}/tls/tls.crt", key = "{root}/tls/tls.key" }}
service_ca = "{root}/tls/service-ca.crt"
imap = {{ listen = "127.0.0.1:{imap}" }}
jmap = {{ listen = "127.0.0.1:{jmap}" }}

[server.lmtp]
listen = "127.0.0.1:{lmtp}"
peer = [{{ name = "{EDGE}", role = "edge" }}, {{ name = "{RELAY}", role = "drain" }}]
"#
        );
        std::fs::write(dir.path().join("server.toml"), config).unwrap();
        Self {
            dir,
            ca,
            service,
            imap,
            jmap,
            lmtp,
            password: String::new(),
            running: None,
        }
    }

    /// One that runs, with an account and an app password.
    pub fn new() -> Self {
        let (mut server, _) = Self::without_account();
        server.sign_up();
        server
    }

    /// Makes the account and its app password.
    pub fn sign_up(&mut self) {
        self.admin(&["account", "add", "ada", ADA]);
        self.password = self.admin(&["password", "add", "ada", "laptop"]);
    }

    /// One that runs on a new volume, and the recovery key of that.
    pub fn without_account() -> (Self, String) {
        let (mut server, mut recovery) = (Self::without_volume(), String::new());
        let (made, _) = server.init(&[], |key| {
            key.clone_into(&mut recovery);
            vec![String::new(), key.to_owned()]
        });
        assert!(made.success());
        server.start(&[]);
        (server, recovery)
    }

    /// The same config on another machine, with nothing on it yet. Ada's password is what it was.
    pub fn elsewhere(&self) -> Self {
        let mut other = Self::without_volume();
        other.password.clone_from(&self.password);
        other
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn volume(&self) -> PathBuf {
        self.path("volume")
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    /// The server's binary, told where its config is.
    pub fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_server-under-test"));
        command.arg("--config").arg(self.path("server.toml"));
        command.args(arguments).env_clear();
        command
    }

    /// Makes the volume. `types` is given the recovery key that's shown, and says which lines the
    /// person types. What was printed comes back beside how it ended.
    pub fn init(
        &self,
        env: &[(&str, &str)],
        types: impl FnOnce(&str) -> Vec<String>,
    ) -> (ExitStatus, String) {
        let mut command = self.command(&["init"]);
        command.envs(env.iter().copied());
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.stderr(Stdio::null()).spawn().unwrap();
        let mut shown = BufReader::new(child.stdout.take().unwrap());
        let mut typed = child.stdin.take().unwrap();
        let (mut all, mut types) = (String::new(), Some(types));
        loop {
            let mut line = String::new();
            if shown.read_line(&mut line).unwrap() == 0 {
                break;
            }
            all += &line;
            if let Some(types) = types.take_if(|_| line.starts_with("HOPRECOVERY1-")) {
                for line in types(line.trim()) {
                    writeln!(typed, "{line}").unwrap();
                }
                break;
            }
        }
        // Whoever has no more to say leaves.
        drop(typed);
        shown.read_to_string(&mut all).unwrap();
        (child.wait().unwrap(), all)
    }

    /// Starts the server, and waits until it takes commands.
    pub fn start(&mut self, env: &[(&str, &str)]) {
        self.launch(env);
        self.up();
    }

    /// Starts the server without a volume, and waits until it says so.
    pub fn start_unmade(&mut self) {
        self.launch(&[]);
        wait_for("it to miss its volume", || {
            self.log().contains("there's no volume").then_some(())
        });
    }

    fn launch(&mut self, env: &[(&str, &str)]) {
        assert!(self.running.is_none());
        let mut command = self.command(&["run"]);
        command.envs(env.iter().copied()).stdin(Stdio::null());
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let (said, writes) = (BufReader::new(child.stderr.take().unwrap()), log.clone());
        let reading = std::thread::spawn(move || {
            for line in said.lines() {
                let line = line.unwrap();
                println!("{line}");
                *writes.lock().unwrap() += &(line + "\n");
            }
        });
        self.running = Some(Running {
            child,
            log,
            reading,
        });
    }

    /// Waits until the server that was started takes commands.
    pub fn up(&mut self) {
        let control = self.path("run/server.sock");
        let child = &mut self.running.as_mut().unwrap().child;
        wait_for("the control socket", || {
            assert!(child.try_wait().unwrap().is_none(), "it ended");
            UnixStream::connect(&control).ok()
        });
    }

    pub fn pid(&self) -> u32 {
        self.running.as_ref().unwrap().child.id()
    }

    pub fn log(&self) -> String {
        self.running.as_ref().unwrap().log.lock().unwrap().clone()
    }

    /// Tells it to stop, and waits until all of it has. Gives the log.
    pub fn stop(&mut self) -> String {
        signal("TERM", self.pid());
        let (status, log) = self.ended();
        assert!(status.success(), "{status}");
        log
    }

    /// Kills it without a word, and waits until every process of it is gone.
    pub fn kill(&mut self) {
        self.running.as_mut().unwrap().child.kill().unwrap();
        self.ended();
    }

    fn ended(&mut self) -> (ExitStatus, String) {
        let mut running = self.running.take().unwrap();
        let status = running.child.wait().unwrap();
        running.reading.join().unwrap();
        (
            status,
            Arc::into_inner(running.log).unwrap().into_inner().unwrap(),
        )
    }

    /// Waits until the store has died `times` times since the start.
    pub fn store_died(&self, times: usize) {
        let died = r#""role":"store""#;
        wait_for("the store to die", || {
            let log = self.log();
            let ends = log.lines().filter(|l| l.contains("a process ended"));
            (ends.filter(|l| l.contains(died)).count() >= times).then_some(())
        });
    }

    /// Runs an administrator's command, and gives what it prints.
    pub fn admin(&self, arguments: &[&str]) -> String {
        let Output {
            status,
            stdout,
            stderr,
        } = self.command(arguments).output().unwrap();
        let stderr = String::from_utf8_lossy(&stderr);
        assert!(status.success(), "{arguments:?}: {stderr}");
        String::from_utf8(stdout).unwrap().trim().to_owned()
    }

    /// The process of each role that's running, by name.
    pub fn roles(&self) -> Vec<(String, u32)> {
        let supervisor = self.pid().to_string();
        let mut roles = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            // It may be gone by now.
            let read = |name| std::fs::read_to_string(entry.path().join(name)).unwrap_or_default();
            let status = read("status");
            let parent = status.lines().find_map(|l| l.strip_prefix("PPid:\t"));
            let command = read("cmdline");
            if let Some(role) = command.strip_prefix("hopmail-server\0role\0")
                && parent == Some(&supervisor)
            {
                roles.push((role.trim_end_matches('\0').to_owned(), pid));
            }
        }
        roles.sort();
        roles
    }

    /// An LMTP connection as `name` with a certificate of `ca`, if it gets as far as a greeting.
    pub fn lmtp_as(&self, client: Option<(&Ca, &str)>) -> Option<Lmtp> {
        let mut line = Line(self.connect(self.lmtp, client, &[]));
        line.reply()?.starts_with("220 ").then_some(Lmtp(line))
    }

    /// The edge's own, once the front end takes it.
    pub fn lmtp(&self) -> Lmtp {
        wait_for("a greeting", || self.lmtp_as(Some((&self.service, EDGE))))
    }

    /// Delivers a message until it's taken, as an edge does.
    pub fn deliver(&self, message: &str) {
        wait_for("the message to be taken", || {
            let client = self.lmtp_as(Some((&self.service, EDGE)));
            let answer = client?.send(message)?;
            assert!(!answer.starts_with('5'), "{answer}");
            answer.starts_with("250 ").then_some(())
        });
    }

    /// What a drain's config says to deliver here, its certificate for [`RELAY`] included.
    pub fn drain_deliver(&self) -> String {
        let (cert, key) = self.service.sign(RELAY);
        for (name, text) in [
            ("ca.pem", self.ca.cert.pem()),
            ("cert.pem", cert.pem()),
            ("key.pem", key.serialize_pem()),
        ] {
            std::fs::write(self.path(name), text).unwrap();
        }
        let (port, dir) = (self.lmtp, self.dir.path().display());
        format!(
            r#"{{ lmtp = "localhost:{port}", tls = true, ca = "{dir}/ca.pem", cert = "{dir}/cert.pem", key = "{dir}/key.pem" }}"#
        )
    }

    /// The command that signs Ada in.
    pub fn login(&self) -> String {
        let plain = format!("\0{ADA}\0{}", self.password);
        format!("AUTHENTICATE PLAIN {}", STANDARD.encode(plain))
    }

    /// An IMAP connection, before sign-in.
    pub fn imap(&self) -> Imap {
        let mut imap = Imap(Line(self.connect(self.imap, None, &["imap"])));
        let greeting = imap.0.line().unwrap();
        assert!(greeting.starts_with("* OK "), "{greeting}");
        imap
    }

    /// An IMAP connection that's signed in and has selected the inbox, with what that answered.
    pub fn inbox(&self) -> (Imap, String) {
        let login = self.login();
        let mut imap = wait_for("a sign-in", || {
            let mut imap = self.imap();
            let answer = imap.try_command(&login)?;
            let later = answer.contains("[UNAVAILABLE]");
            assert!(
                later || answer.contains("\r\nt OK ") || answer.starts_with("t OK "),
                "{answer}"
            );
            (!later).then_some(imap)
        });
        let selected = imap.ok("SELECT INBOX (CONDSTORE)");
        (imap, selected)
    }

    /// Each message in the inbox: its UID, and all of it.
    pub fn messages(&self) -> Vec<(u32, String)> {
        let (mut imap, _) = self.inbox();
        imap.messages()
    }

    /// A connection that names the protocols in `alpn`.
    pub fn connect(&self, port: u16, client: Option<(&Ca, &str)>, alpn: &[&str]) -> Tls {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.cert.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(hopmail_core::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match client {
            None => config.with_no_client_auth(),
            Some((ca, name)) => {
                let (cert, key) = ca.sign(name);
                let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
                let chain = vec![cert.der().clone()];
                config.with_client_auth_cert(chain, key).unwrap()
            }
        };
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        let name = ServerName::try_from("localhost").unwrap();
        let tls = ClientConnection::new(Arc::new(config), name).unwrap();
        // The ports open a moment after the control socket.
        let stream = wait_for("the port", || TcpStream::connect(("127.0.0.1", port)).ok());
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        BufReader::new(StreamOwned::new(tls, stream))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(running) = &mut self.running {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
    }
}

/// Sends a process a signal.
pub fn signal(name: &str, pid: u32) {
    let mut kill = Command::new("kill");
    let sent = kill.args(["-s", name, &pid.to_string()]).status().unwrap();
    assert!(sent.success());
}

/// Every file below `dir`.
pub fn files(dir: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all.extend(files(&path));
        } else {
            all.push(path);
        }
    }
    all
}

pub type Tls = BufReader<StreamOwned<ClientConnection, TcpStream>>;

/// A connection that speaks in lines. What's read is `None` once the other side is gone; one that
/// says nothing for too long fails the test.
pub struct Line(pub Tls);

impl Line {
    pub fn read<T>(read: std::io::Result<T>) -> Option<T> {
        use std::io::ErrorKind::{TimedOut, WouldBlock};
        if let Err(e) = &read {
            assert!(!matches!(e.kind(), TimedOut | WouldBlock), "no answer");
        }
        read.ok()
    }

    pub fn write(&mut self, text: &str) -> Option<()> {
        let stream = self.0.get_mut();
        Self::read(
            stream
                .write_all(text.as_bytes())
                .and_then(|()| stream.flush()),
        )
    }

    pub fn line(&mut self) -> Option<String> {
        let mut line = String::new();
        Self::read(self.0.read_line(&mut line)).filter(|n| *n > 0)?;
        Some(line)
    }

    /// One LMTP reply, all its lines.
    fn reply(&mut self) -> Option<String> {
        let mut all = String::new();
        loop {
            let line = self.line()?;
            all += &line;
            if line.as_bytes().get(3) == Some(&b' ') {
                return Some(all);
            }
        }
    }
}

pub struct Lmtp(Line);

impl Lmtp {
    /// Sends a message to Ada, and gives the answer to it, or the first that refuses. `None` if the
    /// connection ended before there was one.
    pub fn send(&mut self, message: &str) -> Option<String> {
        for (command, good) in [
            ("LHLO mx.example.org".to_owned(), "250"),
            ("MAIL FROM:<bob@shop.example>".to_owned(), "250"),
            (format!("RCPT TO:<{ADA}>"), "250"),
            ("DATA".to_owned(), "354"),
        ] {
            self.0.write(&format!("{command}\r\n"))?;
            let answer = self.0.reply()?;
            if !answer.starts_with(good) {
                return Some(answer);
            }
        }
        self.0.write(&format!("{message}.\r\n"))?;
        self.0.reply()
    }
}

pub struct Imap(Line);

impl Imap {
    /// What a command is answered with, literals and all, up to its last line.
    pub fn try_command(&mut self, command: &str) -> Option<String> {
        self.0.write(&format!("t {command}\r\n"))?;
        let mut all = String::new();
        loop {
            let line = self.0.line()?;
            all += &line;
            if line.starts_with("t ") {
                return Some(all);
            }
            if let Some(size) = literal(&line) {
                let mut bytes = vec![0; size];
                Line::read(self.0.0.read_exact(&mut bytes))?;
                all += std::str::from_utf8(&bytes).unwrap();
            }
        }
    }

    /// The same for one that has to work.
    pub fn ok(&mut self, command: &str) -> String {
        let answer = self.try_command(command).expect("an answer");
        let last = answer.lines().last().unwrap();
        assert!(last.starts_with("t OK "), "{command}: {answer}");
        answer
    }

    /// Each message in the selected mailbox: its UID, and all of it.
    pub fn messages(&mut self) -> Vec<(u32, String)> {
        let answer = self.ok("UID FETCH 1:* (UID BODY.PEEK[])");
        let mut rest = answer.as_str();
        let mut all = Vec::new();
        while let Some((line, after)) = rest.split_once("\r\n") {
            rest = after;
            let Some(size) = literal(line) else { continue };
            let (_, uid) = line.split_once("UID ").unwrap();
            let uid = uid.split_once(' ').unwrap().0.parse().unwrap();
            let (message, after) = rest.split_at(size);
            all.push((uid, message.to_owned()));
            rest = after;
        }
        all
    }

    /// The flags of the one message with this UID.
    pub fn flags(&mut self, uid: u32) -> String {
        let answer = self.ok(&format!("UID FETCH {uid} (FLAGS)"));
        let (_, flags) = answer.split_once("FLAGS (").unwrap();
        flags.split_once(')').unwrap().0.to_owned()
    }

    /// What's said until the server closes the connection.
    pub fn rest(mut self) -> String {
        std::iter::from_fn(|| self.0.line()).collect()
    }
}

/// The size of the literal that begins after this line.
fn literal(line: &str) -> Option<usize> {
    let size = line.trim_end().strip_suffix('}')?;
    size.rsplit_once('{')?.1.parse().ok()
}
