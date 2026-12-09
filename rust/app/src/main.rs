mod argv;
mod cli;
mod getopt;
mod original;
mod session;
mod text;
mod units;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    original::report_fallbacks();
    let argv: Vec<OsString> = std::env::args_os().collect();
    // Routing is by the root command only: `units::dispatch` hands the whole argv to `cli::run`.
    if std::env::var_os("RUST_ANYTHING_MODE").is_none_or(|mode| mode != "old")
        && let Ok(matches) = cli::command().try_get_matches_from([cli::ROOT])
        && let Some(code) = units::dispatch(cli::ROOT, &matches)
    {
        return code;
    }
    original::run(&argv[1..])
}
