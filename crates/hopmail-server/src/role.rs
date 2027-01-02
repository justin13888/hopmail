//! The roles a process of the server can have, and what the supervisor tells each.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use hopmail_core::config::LogConfig;
use hopmail_model::Protocol;
use serde::{Deserialize, Serialize};

use crate::config::{CertFiles, Config, Peer};
use crate::store::Access;
use crate::tls::Clients;

/// What a process does. The supervisor isn't one: it starts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    /// Holds the keys and the volume.
    Store,
    /// Reads what's in messages, for one account.
    Parse,
    /// Where mail arrives.
    Lmtp,
    /// IMAP.
    Imap,
    /// JMAP.
    Jmap,
}

impl Role {
    /// All of them.
    pub const ALL: [Self; 5] = [Self::Store, Self::Parse, Self::Lmtp, Self::Imap, Self::Jmap];

    /// As on the command line, in logs and in metrics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Parse => "parse",
            Self::Lmtp => "lmtp",
            Self::Imap => "imap",
            Self::Jmap => "jmap",
        }
    }

    /// What it may ask the store for. `None` if it's no front end.
    pub fn access(self) -> Option<Access> {
        match self {
            Self::Store | Self::Parse => None,
            Self::Lmtp => Some(Access::delivery()),
            Self::Imap => Some(Access::sign_in([Protocol::Mail])),
            Self::Jmap => Some(Access::sign_in([Protocol::Mail])),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let role = Self::ALL.into_iter().find(|r| r.name() == s);
        role.ok_or_else(|| format!("no role is called `{s}`"))
    }
}

/// What a process is told when it starts: only what its role needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// `log.level`.
    pub log_level: String,
    /// `log.format`.
    pub log_format: hopmail_core::config::LogFormat,
    /// `-v` less `-q`.
    pub verbosity: i8,
    /// `server.max_message_size`.
    pub max_message: u64,
    /// The rest.
    pub own: Own,
}

/// What differs by role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Own {
    /// For [`Role::Store`].
    Store(StoreSettings),
    /// For [`Role::Parse`].
    Parse,
    /// For a front end.
    Front(FrontSettings),
}

/// What the store is told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSettings {
    /// The volume's directory.
    pub volume: PathBuf,
    /// The root key's file.
    pub root_key: PathBuf,
    /// Whether this is the first start, which makes the volume and its keys, or ordinary service.
    pub first_start: bool,
}

/// What a front end is told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontSettings {
    /// The name clients connect to.
    pub hostname: String,
    /// The domains accounts here have addresses in.
    pub domains: Vec<String>,
    /// The certificate.
    pub tls: CertFiles,
    /// Who may connect.
    pub clients: Clients,
    /// Who may deliver. Empty but for LMTP.
    pub peers: Vec<Peer>,
    /// Connections open at once.
    pub max_connections: u32,
}

impl Settings {
    /// What a process of `role` is told. `None` if it doesn't run here.
    pub fn new(config: &Config, role: Role, verbosity: i8) -> Option<Self> {
        let front = |listener: &crate::config::Listener, clients, peers| {
            Own::Front(FrontSettings {
                hostname: config.hostname.clone(),
                domains: config.domains.clone(),
                tls: listener.tls.clone(),
                clients,
                peers,
                max_connections: config.max_connections,
            })
        };
        let anyone = |alpn: &[&str]| Clients::Anyone {
            alpn: alpn.iter().map(ToString::to_string).collect(),
        };
        let own = match role {
            Role::Store => Own::Store(StoreSettings {
                volume: config.volume.clone(),
                root_key: config.root_key.clone(),
                first_start: false,
            }),
            Role::Parse => Own::Parse,
            Role::Imap => front(config.imap.as_ref()?, anyone(&["imap"]), Vec::new()),
            Role::Jmap => front(
                config.jmap.as_ref()?,
                anyone(&["h2", "http/1.1"]),
                Vec::new(),
            ),
            Role::Lmtp => {
                let lmtp = config.lmtp.as_ref()?;
                let ca = lmtp.service_ca.clone();
                let clients = Clients::WithCertificate { ca };
                front(&lmtp.listener, clients, lmtp.peers.clone())
            }
        };
        Some(Self {
            log_level: config.log.level.clone(),
            log_format: config.log.format,
            verbosity,
            max_message: config.max_message_size.bytes(),
            own,
        })
    }

    /// What's told to the store that makes the volume.
    pub fn first_start(config: &Config, verbosity: i8) -> Option<Self> {
        let mut settings = Self::new(config, Role::Store, verbosity)?;
        if let Own::Store(store) = &mut settings.own {
            store.first_start = true;
        }
        Some(settings)
    }

    /// Logging, as a process sets it up.
    pub fn log(&self) -> LogConfig {
        LogConfig {
            level: self.log_level.clone(),
            format: self.log_format,
            ..LogConfig::default()
        }
    }
}
