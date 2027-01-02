//! The command line, and what each command does.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hopmail_core::cli::out;

use crate::config::Config;
use crate::first_start::{Console, Restoring};
use crate::role::Role;
use crate::supervisor::ThisBinary;
use crate::{admin, backend, process, server};

#[derive(Parser)]
#[command(
    name = "hopmail-server",
    version,
    about = "Mail, calendars and contacts on files that outlive the software"
)]
struct Cli {
    /// Config file.
    #[arg(
        short,
        long,
        global = true,
        env = "HOPMAIL_CONFIG",
        default_value = "/etc/hopmail/server.toml"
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
    /// Run the server.
    Run,
    /// First start: make the volume, the root key and the recovery key, which is shown once and
    /// typed back.
    Init,
    /// Put a backup into use that was copied to the volume's place, with the server stopped. Checks
    /// everything first, and asks for the recovery key if there's no root key.
    Restore {
        /// Go on without the files that are damaged or missing. They're listed either way.
        #[arg(long)]
        accept_damage: bool,
        /// Don't ask before anything is changed.
        #[arg(long)]
        yes: bool,
    },
    /// Make a root key and nothing else, for a place that `init` can't write to.
    RootKey {
        /// Where to write it. Nothing may be there yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Config commands.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Be one of the server's processes. Only the server itself starts these.
    #[command(hide = true)]
    Role { role: Role },
    /// Commands to the running server, as its own user.
    #[command(flatten)]
    Admin(admin::Command),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Parse and validate the config file, and load the certificates it names.
    Check,
}

/// The whole program. It starts itself again for each role ([`ThisBinary`]), so whatever binary this
/// is the `main` of is the server.
pub fn main() -> ExitCode {
    hopmail_core::cli::owner_only_umask();
    let ran = hopmail_core::harden::process().and_then(|()| {
        let cli = Cli::parse();
        let verbosity = hopmail_core::cli::verbosity(cli.verbose, cli.quiet);
        run(cli, verbosity)
    });
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            hopmail_core::cli::err("hopmail-server", &e);
            ExitCode::FAILURE
        }
    }
}

fn console() -> Result<Console, String> {
    Console::take().map_err(|e| format!("the terminal: {e}"))
}

fn run(cli: Cli, verbosity: i8) -> Result<(), String> {
    let load = || Config::load(&cli.config).map_err(|e| e.to_string());
    let load_alone = || Config::load_alone(&cli.config).map_err(|e| e.to_string());
    match cli.cmd {
        Cmd::Role { role } => process::main(role),
        Cmd::Config(ConfigCmd::Check) => {
            load()?;
            out("server: ok");
            Ok(())
        }
        Cmd::Init => {
            let config = load_alone()?;
            let mut console = console()?;
            let made = server::init(&config, verbosity, &ThisBinary, &mut console);
            hopmail_core::cli::runtime()?.block_on(made)
        }
        Cmd::Restore { accept_damage, yes } => {
            let config = load_alone()?;
            let options = Restoring { accept_damage, yes };
            let (launch, console) = (&ThisBinary, &mut console()?);
            let restored = server::restore(&config, verbosity, launch, options, console);
            hopmail_core::cli::runtime()?.block_on(restored)
        }
        Cmd::RootKey { out: path } => {
            backend::make_root_key(&path).map_err(|e| e.to_string())?;
            let path = path.display();
            out(&format!(
                "{path}: made. Keep a copy apart from the volume and its backups"
            ));
            Ok(())
        }
        Cmd::Run => {
            let config = load()?;
            hopmail_core::cli::runtime()?.block_on(async {
                let _guard = hopmail_core::telemetry::init(
                    &config.log,
                    &config.telemetry,
                    verbosity,
                    "hopmail-server",
                )?;
                let version = env!("CARGO_PKG_VERSION");
                tracing::info!(version, "hopmail server starting");
                server::run(config, verbosity).await
            })
        }
        Cmd::Admin(command) => {
            let config = load_alone()?;
            hopmail_core::cli::runtime()?.block_on(async {
                let store = server::connect(&config).await?;
                admin::run(command, &config, &store, &mut std::io::stdout()).await
            })
        }
    }
}
