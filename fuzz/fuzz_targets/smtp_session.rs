//! A whole SMTP session from the client's side: commands, pipelining, DATA and BDAT, smuggling
//! attempts. Accepted messages go to a throwaway spool.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

struct World {
    rt: tokio::runtime::Runtime,
    parts: hopmail_relay::run::Parts,
    _dir: tempfile::TempDir,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("link.key");
        hopmail_core::link::LinkKey::create(&key).unwrap();
        let drain = hopmail_core::link::LinkKey::create(&dir.path().join("drain.key"))
            .unwrap()
            .0
            .public();
        let toml = format!(
            r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:1"
data_dir = "{data}"
default_target = "me@mail.internal"
seal = {{ none = true }}
link = {{ listen = "127.0.0.1:0", key = "{key}", drain_key = "{drain}" }}
limits = {{ banner_delay = "0s", idle_timeout = "1s" }}
"#,
            data = dir.path().join("data").display(),
            key = key.display(),
        );
        let cfg = hopmail_core::config::RelayFile::parse(&toml).unwrap().relay;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut reg = Default::default();
        let parts = rt.block_on(async { hopmail_relay::run::open(&cfg, &mut reg).unwrap() });
        World {
            rt,
            parts,
            _dir: dir,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let w = world();
    w.rt.block_on(hopmail_relay::smtp::fuzz_session(&w.parts, data));
});
