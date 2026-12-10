//! `hopmail-drain`: the private side of hopmail. It takes sealed messages from the relay, opens
//! them, and delivers them to the mail server. See the README.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hopmail_core::cli::out;
use hopmail_core::config::DrainFile;

#[derive(Parser)]
#[command(
    name = "hopmail-drain",
    version,
    about = "The private side of hopmail: opens sealed mail and delivers it to your mail server"
)]
struct Cli {
    /// Config file.
    #[arg(
        short,
        long,
        global = true,
        env = "HOPMAIL_CONFIG",
        default_value = "/etc/hopmail/drain.toml"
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
    /// Run the drain: take sealed mail, open it, deliver it.
    Run,
    /// Generate a post-quantum age keypair for sealing: the identity goes to a new file (mode
    /// 0600), the recipient (public) to stdout for the relay's `seal.recipients`.
    Keygen {
        /// Where to write the identity. Must not exist.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Config commands.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Create the link key (Ed25519) at `--out` unless it exists, and print its public key for
    /// the relay's `link.drain_key`.
    LinkKey {
        /// The key file. Created with mode 0600 if missing; an existing key is kept.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Estimate the memory this config needs, with the breakdown and a Kubernetes request and
    /// limit. Values the config file doesn't set are asked for (or defaulted without a terminal).
    Size,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Parse and validate the config file, and load the keys and certificates it names.
    Check,
}

fn main() -> ExitCode {
    hopmail_core::cli::owner_only_umask();
    if let Err(e) = hopmail_core::harden::process() {
        hopmail_core::cli::err("hopmail-drain", &e);
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    let verbosity = hopmail_core::cli::verbosity(cli.verbose, cli.quiet);
    match run(cli, verbosity) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            hopmail_core::cli::err("hopmail-drain", &e);
            ExitCode::FAILURE
        }
    }
}

fn load(path: &Path) -> Result<DrainFile, String> {
    DrainFile::load(path).map_err(|e| e.to_string())
}

fn run(cli: Cli, verbosity: i8) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { out: path } => {
            use hopmail_core::secret::{ExposeSecret as _, SecretVec};
            let kp = hopmail_core::seal::generate();
            let mut file = SecretVec::with_capacity(kp.identity.expose_secret().len() + 1);
            file.extend_from_slice(kp.identity.expose_secret().as_bytes());
            file.extend_from_slice(b"\n");
            hopmail_core::cli::write_private(&path, &file)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            out(&kp.recipient);
            Ok(())
        }
        Cmd::Size => {
            out(hopmail_core::memory::drain_command(&cli.config)?.trim_end());
            Ok(())
        }
        Cmd::LinkKey { out: path } => {
            let (key, _) = hopmail_core::link::LinkKey::create(&path).map_err(|e| e.to_string())?;
            out(&key.public().to_string());
            Ok(())
        }
        Cmd::Config(ConfigCmd::Check) => {
            let cfg = load(&cli.config)?;
            let mut reg = prometheus_client::registry::Registry::default();
            hopmail_drain::run::prepare(&cfg.drain, &mut reg)?;
            out("drain: ok");
            Ok(())
        }
        Cmd::Run => serve(&cli.config, load(&cli.config)?, verbosity),
    }
}

fn serve(path: &Path, cfg: DrainFile, verbosity: i8) -> Result<(), String> {
    let d = cfg.drain.clone();
    // Before the sandbox, which hides /sys.
    let memory = hopmail_core::memory::check(
        &hopmail_core::memory::drain(d.concurrency, d.max_message_size.bytes()),
        hopmail_core::memory::cgroup_limit(),
    );
    // The sandbox only grants paths that exist.
    hopmail_core::cli::create_private_dir(&d.data_dir)
        .map_err(|e| format!("drain.data_dir {}: {e}", d.data_dir.display()))?;
    // Before the runtime starts any thread, so every thread is inside the sandbox.
    let sandbox = match cfg
        .sandbox
        .build(path, &d.files(), std::slice::from_ref(&d.data_dir))
    {
        Some(sb) => sb.apply()?,
        None => hopmail_core::harden::SandboxStatus::Off,
    };
    let rt = hopmail_core::cli::runtime()?;
    rt.block_on(async move {
        let _guard =
            hopmail_core::telemetry::init(&cfg.log, &cfg.telemetry, verbosity, "hopmail-drain")?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            "hopmail drain starting"
        );
        if let Some(m) = memory {
            tracing::warn!(kind = hopmail_core::telemetry::kind::MEMORY, "{m}");
        }
        hopmail_core::harden::report(sandbox);
        let mut registry = prometheus_client::registry::Registry::default();
        hopmail_core::ops::register_build_info(&mut registry);
        let prepared = hopmail_drain::run::prepare(&d, &mut registry)?;
        hopmail_drain::run::run(
            d,
            prepared,
            registry,
            cfg.telemetry.listen,
            hopmail_core::cli::signals(),
        )
        .await
    })
}
