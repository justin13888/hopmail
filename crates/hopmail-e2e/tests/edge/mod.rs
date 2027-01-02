//! A relay and its drain in this process, on loopback, for tests of what they deliver to.

use std::path::Path;
use std::sync::Arc;

use hopmail_core::config::{DrainFile, RelayFile};
use hopmail_core::secret::ExposeSecret as _;
use hopmail_drain::metrics::DrainMetrics;
use hopmail_e2e::harness::{free_port, free_udp_port, link_key, wait_for_port};
use hopmail_relay::model::AliasState;
use tokio::sync::watch;

/// Starts the two with their files in `dir`. Mail to `shop@example.org`, and to `old@example.org`,
/// which is disabled, goes to `target`, the way `deliver` says, which is the TOML of
/// `drain.deliver`. Gives the relay's SMTP port, the drain's metrics, and what stops both once it's
/// true or gone.
pub async fn start(
    dir: &Path,
    hostname: &str,
    target: &str,
    deliver: &str,
) -> (u16, DrainMetrics, watch::Sender<bool>) {
    let keys = hopmail_core::seal::generate();
    std::fs::write(dir.join("drain.key"), keys.identity.expose_secret()).unwrap();
    std::fs::write(
        dir.join("directory.key"),
        hopmail_core::hash::HashKey::generate().to_hex().as_str(),
    )
    .unwrap();
    let (smtp, link) = (free_port(), free_udp_port());
    let (relay_key, drain_key) = (
        link_key(&dir.join("relay-link.key")),
        link_key(&dir.join("drain-link.key")),
    );
    let at = dir.display();
    let relay = RelayFile::parse(&format!(
        r#"
[relay]
hostname = "{hostname}"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{at}/relay"
directory_key_file = "{at}/directory.key"
default_target = "{target}"
seal = {{ recipients = ["{}"] }}
limits = {{ banner_delay = "0s" }}

[relay.link]
listen = "127.0.0.1:{link}"
key = "{at}/relay-link.key"
drain_key = "{drain_key}"
"#,
        keys.recipient
    ))
    .unwrap()
    .relay;
    let drain = DrainFile::parse(&format!(
        r#"
[drain]
data_dir = "{at}/drain"
retry_interval = "300ms"
identities = ["{at}/drain.key"]
expect_stanzas = 1
deliver = {deliver}

[drain.link]
relay = "127.0.0.1:{link}"
key = "{at}/drain-link.key"
relay_key = "{relay_key}"
"#
    ))
    .unwrap()
    .drain;

    let (stop, stopped) = watch::channel(false);
    let mut registry = prometheus_client::registry::Registry::default();
    let parts = hopmail_relay::run::open(&relay, &mut registry).unwrap();
    add_aliases(&parts).await;
    let deps = hopmail_relay::run::Deps {
        verify: Arc::new(hopmail_relay::auth::Offline::default()),
    };
    tokio::spawn(hopmail_relay::run::run(
        parts,
        deps,
        registry,
        None,
        stopped.clone(),
    ));
    wait_for_port(smtp).await;
    let mut registry = prometheus_client::registry::Registry::default();
    let prepared = hopmail_drain::run::prepare(&drain, &mut registry).unwrap();
    let metrics = prepared.metrics.clone();
    tokio::spawn(hopmail_drain::run::run(
        drain, prepared, registry, None, stopped,
    ));
    (smtp, metrics, stop)
}

async fn add_aliases(parts: &hopmail_relay::run::Parts) {
    let user = hopmail_relay::model::User {
        id: "local:me".into(),
        name: "me".into(),
        sealed_target: None,
        account_public: None,
        admin: true,
        chosen_alias_limit: 10,
        created_at: 0,
    };
    parts.aliases.ensure_user(user).await.unwrap();
    for (email, state) in [
        ("shop@example.org", AliasState::Enabled),
        ("old@example.org", AliasState::Disabled),
    ] {
        let alias = hopmail_relay::aliases::NewAlias {
            email: Some(email.into()),
            state: Some(state),
            ..Default::default()
        };
        parts.aliases.create("local:me", alias).await.unwrap();
    }
}
