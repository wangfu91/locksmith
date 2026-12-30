//! Windows command-line tool for finding processes that use a path.

mod cli;
mod discovery;
mod file_holders;
mod handle_ext;
mod nt_ext;
mod path_ext;
mod process_ext;
mod string_ext;
mod workers;

fn main() -> std::process::ExitCode {
    cli::run()
}
