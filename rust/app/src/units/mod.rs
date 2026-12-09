//! Lifted: Rust answers every command; no fallback to the original and no kill switch.

use std::process::ExitCode;

use clap::ArgMatches;

mod config;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        "openfortivpn" => Some(config::run(command, matches)),
        _ => None,
    }
}
