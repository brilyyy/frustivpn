mod argv;
mod cli;
mod session;

fn main() -> std::process::ExitCode {
    cli::run()
}
