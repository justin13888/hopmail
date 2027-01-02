//! `cluster <run> [--reader FILE] [--rounds N] [--seed N] [--fault NAME]...`: breaks the machines that
//! `cluster/install.sh` made, and counts the mail. See `hopmail_e2e::cluster`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let plan = hopmail_e2e::cluster::plan(std::env::args().skip(1));
    match plan.and_then(|plan| hopmail_e2e::cluster::run(&plan)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            hopmail_core::cli::err("cluster", &why);
            ExitCode::FAILURE
        }
    }
}
