//! `hopmail-relay`: the public side of hopmail. It answers SMTP for your domains, seals each
//! message to the drain's key, and hands it over. See the README.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hopmail_core::cli::out;
use hopmail_core::config::RelayFile;
use hopmail_relay::control::{Request, Response, call};
use hopmail_relay::model::{AliasState, Scope};

#[derive(Parser)]
#[command(
    name = "hopmail-relay",
    version,
    about = "The public side of hopmail: SMTP in, sealed to a key this host doesn't hold"
)]
struct Cli {
    /// Config file.
    #[arg(
        short,
        long,
        global = true,
        env = "HOPMAIL_CONFIG",
        default_value = "/etc/hopmail/relay.toml"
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
    /// Run the relay: SMTP in, seal, hand off.
    Run,
    /// Config commands.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Print the OpenAPI 3.1 document of the public API.
    Openapi,
    /// Create the directory key (for `relay.directory_key_file`) at `--out`. Refuses to overwrite:
    /// a lost or replaced key makes every alias unknown. Keep it outside `data_dir`, and back it
    /// up separately.
    DirectoryKey {
        /// The key file, created with mode 0600.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Create the link key (Ed25519) at `--out` unless it exists, and print its public key for
    /// the drain's `link.relay_key`.
    LinkKey {
        /// The key file. Created with mode 0600 if missing; an existing key is kept.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Manage users on the running relay.
    #[command(subcommand)]
    User(UserCmd),
    /// Manage API tokens on the running relay.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Manage aliases on the running relay.
    #[command(subcommand)]
    Alias(AliasCmd),
    /// Spool usage.
    Status,
    /// Estimate the memory this config needs, with the breakdown and a Kubernetes request and
    /// limit. Values the config file doesn't set are asked for (or defaulted without a terminal).
    Size,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Parse and validate the config file, and load the keys and certificates it names.
    Check,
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
        /// Make them an admin. Without `--admin` or `--no-admin` an existing user keeps their
        /// flag, and a new one is not an admin.
        #[arg(long, conflicts_with = "no_admin")]
        admin: bool,
        /// Take their admin rights away.
        #[arg(long)]
        no_admin: bool,
    },
    /// Set or clear any user's own delivery target, `oidc:` users included.
    SetTarget {
        /// User id, e.g. `oidc:<subject>` as `user list` shows it.
        id: String,
        /// Where their mail goes.
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        target: Option<String>,
        /// Remove their target, so their mail goes to the relay's `default_target`.
        #[arg(long)]
        clear: bool,
    },
    /// Set how many addresses a user may choose rather than have generated, deleted ones
    /// included. New users get `relay.chosen_alias_limit`.
    SetLimit {
        /// User id, e.g. `oidc:<subject>` as `user list` shows it.
        id: String,
        /// The new limit. One below what they already hold only stops new choices.
        limit: u32,
    },
    /// Let one user manage another's aliases in the web UI, or end it. Recorded in the owner's
    /// history and the log.
    #[command(subcommand)]
    Delegate(DelegateCmd),
    /// List users.
    List,
    /// Remove a user with their tokens and aliases.
    Remove {
        /// User id, e.g. `local:me`.
        id: String,
    },
}

#[derive(Subcommand)]
enum DelegateCmd {
    /// Let DELEGATE manage USER's aliases. Not their tokens, account key, history or inboxes.
    Add {
        /// Whose aliases: a user id, e.g. `oidc:<subject>` as `user list` shows it.
        user: String,
        /// Who may manage them: a user id.
        delegate: String,
    },
    /// End DELEGATE's access, at once.
    Remove {
        /// Whose aliases: a user id.
        user: String,
        /// Who managed them: a user id.
        delegate: String,
    },
    /// List delegates.
    List {
        /// Only this user's.
        #[arg(long)]
        user: Option<String>,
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
    /// Set or clear an alias's own inboxes. Every message goes to each of them.
    #[command(
        group = clap::ArgGroup::new("what").required(true),
        override_usage = "hopmail-relay alias set-target <ALIAS> <INBOX>...\n       hopmail-relay alias set-target <ALIAS> --clear"
    )]
    SetTarget {
        /// Alias address or id.
        alias: String,
        /// The inboxes, instead of the owner's target.
        #[arg(group = "what", value_name = "INBOX")]
        targets: Vec<String>,
        /// Go back to the owner's target.
        #[arg(long, group = "what")]
        clear: bool,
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
    /// Deliver here instead of to the owner's target. Repeat it for several inboxes, each of
    /// which gets every message.
    #[arg(long = "target")]
    targets: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum StateArg {
    Enabled,
    Disabled,
    Paused,
    Deleted,
}

fn main() -> ExitCode {
    hopmail_core::cli::owner_only_umask();
    if let Err(e) = hopmail_core::harden::process() {
        hopmail_core::cli::err("hopmail-relay", &e);
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    let verbosity = hopmail_core::cli::verbosity(cli.verbose, cli.quiet);
    match run(cli, verbosity) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            hopmail_core::cli::err("hopmail-relay", &e);
            ExitCode::FAILURE
        }
    }
}

fn load(path: &Path) -> Result<RelayFile, String> {
    RelayFile::load(path).map_err(|e| e.to_string())
}

/// The control request for a `user` subcommand. `admin` is `None` unless `--admin` or
/// `--no-admin` was given, so updating a user leaves their flag alone.
fn user_request(c: UserCmd) -> Request {
    match c {
        UserCmd::Add {
            name,
            target,
            admin,
            no_admin,
        } => Request::UserAdd {
            name,
            target,
            admin: (admin || no_admin).then_some(admin),
        },
        UserCmd::SetTarget { id, target, .. } => Request::UserSetTarget { id, target },
        UserCmd::SetLimit { id, limit } => Request::UserSetLimit { id, limit },
        UserCmd::Delegate(DelegateCmd::Add { user, delegate }) => {
            Request::DelegateAdd { user, delegate }
        }
        UserCmd::Delegate(DelegateCmd::Remove { user, delegate }) => {
            Request::DelegateRemove { user, delegate }
        }
        UserCmd::Delegate(DelegateCmd::List { user }) => Request::DelegateList { user },
        UserCmd::List => Request::UserList,
        UserCmd::Remove { id } => Request::UserRemove { id },
    }
}

fn run(cli: Cli, verbosity: i8) -> Result<(), String> {
    match cli.cmd {
        Cmd::Openapi => {
            out(&hopmail_relay::api::openapi()?);
            Ok(())
        }
        Cmd::Size => {
            out(hopmail_core::memory::relay_command(&cli.config)?.trim_end());
            Ok(())
        }
        Cmd::DirectoryKey { out: path } => {
            let key = hopmail_core::hash::HashKey::generate();
            hopmail_core::cli::write_private(&path, key.to_hex().as_bytes())
                .map_err(|e| format!("writing {}: {e}", path.display()))?;
            Ok(())
        }
        Cmd::LinkKey { out: path } => {
            let (key, _) = hopmail_core::link::LinkKey::create(&path).map_err(|e| e.to_string())?;
            out(&key.public().to_string());
            Ok(())
        }
        Cmd::Config(ConfigCmd::Check) => check(&load(&cli.config)?),
        Cmd::Run => serve(&cli.config, load(&cli.config)?, verbosity),
        Cmd::User(c) => control(&cli.config, &user_request(c)),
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
                    targets: a.targets,
                },
                AliasCmd::List { user } => Request::AliasList { user },
                AliasCmd::SetTarget { alias, targets, .. } => {
                    Request::AliasSetTargets { alias, targets }
                }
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
    let resp = call(&cfg.relay.data_dir.join("control.sock"), req)?;
    let lines = |v: Vec<serde_json::Value>| v.into_iter().for_each(|x| out(&x.to_string()));
    match resp {
        Response::Ok => {}
        Response::Error(e) => return Err(e),
        Response::Users(v) => lines(v.iter().map(json).collect()),
        Response::Delegations(v) => lines(v.iter().map(json).collect()),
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

fn check(cfg: &RelayFile) -> Result<(), String> {
    let q = &cfg.relay;
    if !q.seal.none {
        hopmail_core::seal::Recipients::load(&q.seal.recipients)
            .map_err(|e| format!("relay.seal.recipients: {e}"))?;
    }
    if let Some(t) = &q.tls {
        hopmail_core::tls::ReloadingCert::new(&t.cert, &t.key)
            .map_err(|e| format!("relay.tls: {e}"))?;
    }
    hopmail_relay::link::prepare(&q.link)?;
    out("relay: ok");
    Ok(())
}

fn serve(path: &Path, cfg: RelayFile, verbosity: i8) -> Result<(), String> {
    let q = cfg.relay.clone();
    // Before the sandbox, which hides /sys.
    let memory = hopmail_core::memory::check(
        &hopmail_core::memory::relay(q.limits.max_concurrency, q.limits.inflight_memory.bytes()),
        hopmail_core::memory::cgroup_limit(),
    );
    // The sandbox only grants paths that exist.
    hopmail_core::cli::create_private_dir(&q.data_dir)
        .map_err(|e| format!("relay.data_dir {}: {e}", q.data_dir.display()))?;
    // Before the runtime starts any thread, so every thread is inside the sandbox.
    let sandbox = match cfg
        .sandbox
        .build(path, &q.files(), std::slice::from_ref(&q.data_dir))
    {
        Some(sb) => sb.apply()?,
        None => hopmail_core::harden::SandboxStatus::Off,
    };
    let rt = hopmail_core::cli::runtime()?;
    rt.block_on(async move {
        let _guard =
            hopmail_core::telemetry::init(&cfg.log, &cfg.telemetry, verbosity, "hopmail-relay")?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            "hopmail relay starting"
        );
        if let Some(m) = memory {
            tracing::warn!(kind = hopmail_core::telemetry::kind::MEMORY, "{m}");
        }
        hopmail_core::harden::report(sandbox);
        let mut registry = prometheus_client::registry::Registry::default();
        hopmail_core::ops::register_build_info(&mut registry);
        let parts = hopmail_relay::run::open(&q, &mut registry)?;
        let verify = Arc::new(hopmail_relay::auth::Dns::new(
            &q.auth.resolver,
            &q.hostname,
        )?);
        let deps = hopmail_relay::run::Deps { verify };
        hopmail_relay::run::run(
            parts,
            deps,
            registry,
            cfg.telemetry.listen,
            hopmail_core::cli::signals(),
        )
        .await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `admin` field `hopmail-relay user add <ARGS>` sends.
    fn admin_of(args: &[&str]) -> Option<bool> {
        let cli = Cli::try_parse_from(["hopmail-relay", "user", "add"].iter().chain(args))
            .expect("parses");
        let Cmd::User(c) = cli.cmd else {
            panic!("not a user command")
        };
        match user_request(c) {
            Request::UserAdd { admin, .. } => admin,
            other => panic!("not user-add: {other:?}"),
        }
    }

    #[test]
    fn user_add_leaves_admin_alone_without_a_flag() {
        assert_eq!(admin_of(&["alice", "--target", "t"]), None);
        assert_eq!(admin_of(&["alice"]), None);
    }

    #[test]
    fn user_add_admin_flags_set_or_clear_it() {
        assert_eq!(admin_of(&["alice", "--admin"]), Some(true));
        assert_eq!(admin_of(&["alice", "--no-admin"]), Some(false));
    }

    /// The request `hopmail-relay user set-target <ARGS>` sends, or the parse error.
    fn set_target(args: &[&str]) -> Result<(String, Option<String>), clap::Error> {
        let cli = Cli::try_parse_from(["hopmail-relay", "user", "set-target"].iter().chain(args))?;
        let Cmd::User(c) = cli.cmd else {
            panic!("not a user command")
        };
        match user_request(c) {
            Request::UserSetTarget { id, target } => Ok((id, target)),
            other => panic!("not user-set-target: {other:?}"),
        }
    }

    #[test]
    fn user_set_target_sets_or_clears() {
        assert_eq!(
            set_target(&["oidc:abc", "me@mail.test"]).unwrap(),
            ("oidc:abc".into(), Some("me@mail.test".into()))
        );
        assert_eq!(
            set_target(&["oidc:abc", "--clear"]).unwrap(),
            ("oidc:abc".into(), None)
        );
        assert!(set_target(&["oidc:abc"]).is_err());
        assert!(set_target(&["oidc:abc", "me@mail.test", "--clear"]).is_err());
    }

    #[test]
    fn user_set_limit_needs_a_number() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["hopmail-relay", "user", "set-limit"].iter().chain(args))
        };
        let Cmd::User(c) = parse(&["oidc:abc", "25"]).unwrap().cmd else {
            panic!("not a user command")
        };
        assert!(matches!(
            user_request(c),
            Request::UserSetLimit { ref id, limit: 25 } if id == "oidc:abc"
        ));
        assert!(parse(&["oidc:abc"]).is_err());
        assert!(parse(&["oidc:abc", "-1"]).is_err());
    }

    #[test]
    fn user_add_admin_flags_conflict() {
        assert!(
            Cli::try_parse_from([
                "hopmail-relay",
                "user",
                "add",
                "alice",
                "--admin",
                "--no-admin"
            ])
            .is_err()
        );
    }
}
