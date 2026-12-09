//! Glue from the front door to the `openfortivpn` command: main.c ported in `crate::cli`, which
//! uses `config_rs::port` (via `fortivpn_core::config`) for `strtob` and `parse_min_tls`.

use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    // Not clap's view of the arguments: the getopt-compatible parser reads them itself.
    let args = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    crate::cli::run(args)
}
