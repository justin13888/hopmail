//! `hopmail`: an inbound mail relay that seals every message to a key the public host doesn't
//! hold. See the README for what it does and how to run it.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hopmail_core::config::Config;
use hopmail_queue::control::{Request, Response, call};
use hopmail_queue::model::{AliasState, Scope};

#[derive(Parser)]
#[command(
    name = "hopmail",
    version,
    about = "Inbound mail relay that seals every message to a key the public host doesn't hold"
)]
struct Cli {
    /// Config file.
    #[arg(
        short,
        long,
        global = true,
        env = "HOPMAIL_CONFIG",
        default_value = "/etc/hopmail/hopmail.toml"
    )]
    config: PathBuf,
    /// More logging (repeatable: debug, trace). Overrides `log.level`; `RUST_LOG` overrides both.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Less logging (repeatable: warn, error).
    #[arg(short, long, global = true, action = clap::ArgAction::Count, conflicts_with = "verbose")]
    quiet: u8,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the public role: SMTP in, seal, spool, hand off.
    Queue,
    /// Run the private role: take sealed mail, open it, deliver it.
    Drain,
    /// Generate a post-quantum age keypair: the identity goes to a new file (mode 0600), the
    /// recipient (public) to stdout.
    Keygen {
        /// Where to write the identity. Must not exist.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Config commands.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Print an OpenAPI 3.1 document.
    Openapi {
        /// Which API.
        #[arg(value_enum, default_value_t = Api::Public)]
        api: Api,
    },
    /// Manage users on a running queue.
    #[command(subcommand)]
    User(UserCmd),
    /// Manage API tokens on a running queue.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Manage aliases on a running queue.
    #[command(subcommand)]
    Alias(AliasCmd),
    /// Queue usage.
    Status,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Parse and validate the config file, and load the keys and certificates it names.
    Check,
}

#[derive(Clone, Copy, ValueEnum)]
enum Api {
    /// MaskedEmail, the addy.io shim and the web UI's endpoints.
    Public,
    /// The queue's lease API, used by pull drains.
    Drain,
    /// The drain's push listener.
    Push,
}

#[derive(Subcommand)]
enum UserCmd {
    /// Add a local user (or update one).
    Add {
        /// Name; the user id becomes `local:<name>`.
        name: String,
        /// Where their mail goes, if not the queue's default target.
        #[arg(long)]
        target: Option<String>,
        /// Make them an admin.
        #[arg(long)]
        admin: bool,
    },
    /// List users.
    List,
    /// Remove a user with their tokens and aliases.
    Remove {
        /// User id, e.g. `local:me`.
        id: String,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Issue a token; the secret is printed once.
    Create {
        /// Owner user id.
        #[arg(long)]
        user: String,
        /// What it may do.
        #[arg(long, value_enum, default_value_t = ScopeArg::Create)]
        scope: ScopeArg,
        /// A label, e.g. `bitwarden`.
        name: String,
    },
    /// List tokens.
    List {
        /// Only this user's.
        #[arg(long)]
        user: Option<String>,
    },
    /// Revoke a token.
    Revoke {
        /// Token id.
        id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    /// Create aliases only.
    Create,
    /// Full MaskedEmail access to the owner's aliases.
    Manage,
}

#[derive(Subcommand)]
enum AliasCmd {
    /// Create an alias.
    Add(AliasAdd),
    /// List aliases.
    List {
        /// Only this user's.
        #[arg(long)]
        user: Option<String>,
    },
    /// Enable, disable (deliver as junk), pause (refuse temporarily) or delete an alias.
    Set {
        /// Alias address or id.
        alias: String,
        /// New state.
        #[arg(value_enum)]
        state: StateArg,
    },
}

#[derive(Args)]
struct AliasAdd {
    /// Owner user id.
    #[arg(long)]
    user: String,
    /// Address; generated if omitted.
    email: Option<String>,
    /// `direct` (default) or a handoff class name.
    #[arg(long)]
    class: Option<String>,
    /// Target override.
    #[arg(long)]
    target: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum StateArg {
    Enabled,
    Disabled,
    Paused,
    Deleted,
}

fn out(s: &str) {
    let _ = writeln!(std::io::stdout(), "{s}");
}

fn fail(s: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "hopmail: {s}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let verbosity =
        i8::try_from(cli.verbose).unwrap_or(i8::MAX) - i8::try_from(cli.quiet).unwrap_or(i8::MAX);
    match run(cli, verbosity) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

fn load(path: &Path) -> Result<Config, String> {
    Config::load(path).map_err(|e| e.to_string())
}

fn run(cli: Cli, verbosity: i8) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { out: path } => {
            let kp = hopmail_core::seal::generate();
            hopmail_queue::run::write_private(&path, format!("{}\n", kp.identity).as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            out(&kp.recipient);
            Ok(())
        }
        Cmd::Openapi { api } => {
            let doc = match api {
                Api::Public => hopmail_queue::api::openapi()?,
                Api::Drain => hopmail_queue::drain_api::openapi()?,
                Api::Push => hopmail_drain::push::openapi()?,
            };
            out(&doc);
            Ok(())
        }
        Cmd::Config(ConfigCmd::Check) => check(&load(&cli.config)?),
        Cmd::Queue => serve_queue(load(&cli.config)?, verbosity),
        Cmd::Drain => serve_drain(load(&cli.config)?, verbosity),
        Cmd::User(c) => control(
            &cli.config,
            &match c {
                UserCmd::Add {
                    name,
                    target,
                    admin,
                } => Request::UserAdd {
                    name,
                    target,
                    admin,
                },
                UserCmd::List => Request::UserList,
                UserCmd::Remove { id } => Request::UserRemove { id },
            },
        ),
        Cmd::Token(c) => control(
            &cli.config,
            &match c {
                TokenCmd::Create { user, scope, name } => Request::TokenCreate {
                    user,
                    scope: match scope {
                        ScopeArg::Create => Scope::Create,
                        ScopeArg::Manage => Scope::Manage,
                    },
                    name,
                },
                TokenCmd::List { user } => Request::TokenList { user },
                TokenCmd::Revoke { id } => Request::TokenRevoke { id },
            },
        ),
        Cmd::Alias(c) => control(
            &cli.config,
            &match c {
                AliasCmd::Add(a) => Request::AliasAdd {
                    user: a.user,
                    email: a.email,
                    class: a.class,
                    state: None,
                    target: a.target,
                },
                AliasCmd::List { user } => Request::AliasList { user },
                AliasCmd::Set { alias, state } => Request::AliasSet {
                    alias,
                    state: match state {
                        StateArg::Enabled => AliasState::Enabled,
                        StateArg::Disabled => AliasState::Disabled,
                        StateArg::Paused => AliasState::Paused,
                        StateArg::Deleted => AliasState::Deleted,
                    },
                },
            },
        ),
        Cmd::Status => control(&cli.config, &Request::Status),
    }
}

/// Sends one control request and prints the answer as JSON (one value per line for lists).
fn control(config: &Path, req: &Request) -> Result<(), String> {
    let cfg = load(config)?;
    let q = cfg.queue.ok_or("the config has no [queue] section")?;
    let resp = call(&q.data_dir.join("control.sock"), req)?;
    let lines = |v: Vec<serde_json::Value>| v.into_iter().for_each(|x| out(&x.to_string()));
    match resp {
        Response::Ok => {}
        Response::Error(e) => return Err(e),
        Response::Users(v) => lines(v.iter().map(json).collect()),
        Response::Tokens(v) => lines(v.iter().map(json).collect()),
        Response::Aliases(v) => lines(v.iter().map(json).collect()),
        Response::NewToken { token, secret } => {
            out(&json(&token).to_string());
            out(&secret);
        }
        s @ Response::Status { .. } => out(&json(&s).to_string()),
    }
    Ok(())
}

fn json<T: serde::Serialize>(x: &T) -> serde_json::Value {
    serde_json::to_value(x).unwrap_or_default()
}

fn check(cfg: &Config) -> Result<(), String> {
    let mut reg = prometheus_client::registry::Registry::default();
    if let Some(q) = &cfg.queue {
        if !q.seal.none {
            hopmail_core::seal::Recipients::load(&q.seal.recipients)
                .map_err(|e| format!("queue.seal.recipients: {e}"))?;
        }
        if let Some(t) = &q.tls {
            hopmail_core::tls::ReloadingCert::new(&t.cert, &t.key)
                .map_err(|e| format!("queue.tls: {e}"))?;
        }
        out("queue: ok");
    }
    if let Some(d) = &cfg.drain {
        hopmail_drain::run::prepare(d, &mut reg)?;
        out("drain: ok");
    }
    Ok(())
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// A shutdown signal: true after the first SIGTERM/SIGINT. A second one exits at once.
fn signals() -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut n = 0;
        loop {
            #[cfg(unix)]
            {
                let mut term =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::error!(error = %e, "can't install the SIGTERM handler");
                            return;
                        }
                    };
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
            n += 1;
            if n > 1 {
                tracing::warn!("second signal: exiting now");
                std::process::exit(130);
            }
            tracing::info!("shutting down; finishing work in hand (signal again to exit now)");
            let _ = tx.send(true);
        }
    });
    rx
}

fn serve_queue(cfg: Config, verbosity: i8) -> Result<(), String> {
    let q = cfg
        .queue
        .clone()
        .ok_or("the config has no [queue] section")?;
    let rt = runtime()?;
    rt.block_on(async move {
        let _guard =
            hopmail_core::telemetry::init(&cfg.log, &cfg.telemetry, verbosity, "hopmail-queue")?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            "hopmail queue starting"
        );
        let mut registry = prometheus_client::registry::Registry::default();
        hopmail_core::ops::register_build_info(&mut registry);
        let parts = hopmail_queue::run::open(&q, &mut registry)?;
        let verify = Arc::new(hopmail_queue::auth::Dns::new(
            &q.auth.resolver,
            &q.hostname,
        )?);
        let deps = hopmail_queue::run::Deps { verify };
        hopmail_queue::run::run(parts, deps, registry, cfg.telemetry.listen, signals()).await
    })
}

fn serve_drain(cfg: Config, verbosity: i8) -> Result<(), String> {
    let d = cfg
        .drain
        .clone()
        .ok_or("the config has no [drain] section")?;
    let rt = runtime()?;
    rt.block_on(async move {
        let _guard =
            hopmail_core::telemetry::init(&cfg.log, &cfg.telemetry, verbosity, "hopmail-drain")?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            "hopmail drain starting"
        );
        let mut registry = prometheus_client::registry::Registry::default();
        hopmail_core::ops::register_build_info(&mut registry);
        let (proc, metrics) = hopmail_drain::run::prepare(&d, &mut registry)?;
        hopmail_drain::run::run(d, proc, metrics, registry, cfg.telemetry.listen, signals()).await
    })
}
