mod argv;
mod cli;
mod getopt;
mod session;
mod text;
mod units;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Routing is by the root command only: `units::dispatch` hands the whole argv to `cli::run`.
    let matches = cli::command().get_matches_from([cli::ROOT]);
    units::dispatch(cli::ROOT, &matches).unwrap_or(ExitCode::FAILURE)
}
