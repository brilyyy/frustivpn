//! Glue from the front door to the `frustivpn` command: main.c ported in `crate::cli`, which
//! uses `frustivpn_config` (via `frustivpn_core::config`) for `strtob` and `parse_min_tls`.

use std::process::ExitCode;

use clap::ArgMatches;
use std::os::unix::ffi::OsStringExt;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    // Not clap's view of the arguments: the getopt-compatible parser reads them itself.
    let args = std::env::args_os().map(|a| a.into_vec()).collect();
    crate::cli::run(args)
}
