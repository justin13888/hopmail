//! What both binaries' command lines share: the runtime, signals, output and private files.

use std::io::Write as _;
use std::path::Path;

/// Prints one line of command output to stdout.
pub fn out(s: &str) {
    let _ = writeln!(std::io::stdout(), "{s}");
}

/// Prints an error to stderr, prefixed with the binary's name.
pub fn err(bin: &str, s: &str) {
    let _ = writeln!(std::io::stderr(), "{bin}: {s}");
}

/// Logging verbosity from the `-v`/`-q` counts: positive is more.
#[must_use]
pub fn verbosity(verbose: u8, quiet: u8) -> i8 {
    i8::try_from(verbose).unwrap_or(i8::MAX) - i8::try_from(quiet).unwrap_or(i8::MAX)
}

/// A multi-threaded tokio runtime.
pub fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// A shutdown signal: true after the first SIGTERM/SIGINT. A second one exits at once. Call from
/// inside the runtime.
#[must_use]
pub fn signals() -> tokio::sync::watch::Receiver<bool> {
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

/// Writes a new file only its owner can read (mode 0600), and syncs it. Fails if it exists.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
