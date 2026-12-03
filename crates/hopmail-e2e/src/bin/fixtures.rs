//! `fixtures [--seed N] [--out DIR]`: writes a fixture set (see `hopmail_e2e::fixtures`), by
//! default to `crates/hopmail-e2e/fixtures/<version>/`. Never overwrites one.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut seed = 1;
    let mut out = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(env!("CARGO_PKG_VERSION"));
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--seed", Some(v)) if v.parse::<u64>().is_ok() => seed = v.parse().unwrap_or(1),
            ("--out", Some(v)) => out = PathBuf::from(v),
            _ => {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"usage: fixtures [--seed N] [--out DIR]\n",
                );
                return ExitCode::FAILURE;
            }
        }
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            hopmail_core::cli::err("fixtures", &e.to_string());
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(hopmail_e2e::fixtures::generate(&out, seed)) {
        Ok(e) => {
            let _ = std::io::Write::write_all(
                &mut std::io::stdout(),
                format!(
                    "wrote {}: {} aliases, {} spooled, {} in custody, {} history records\n",
                    out.display(),
                    e.aliases.len(),
                    e.spooled,
                    e.custody,
                    e.history
                )
                .as_bytes(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            hopmail_core::cli::err("fixtures", &e);
            ExitCode::FAILURE
        }
    }
}
