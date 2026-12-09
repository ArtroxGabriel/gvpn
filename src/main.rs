use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::Parser;

use gabs_vpns::cli::{Cli, run_cli_with_hooks};
use gabs_vpns::config::ConfigStore;
use gabs_vpns::runtime::{Runtime, SystemRunner};
use gabs_vpns::ui::Ui;

const RUN_DIR: &str = "/run/gvpn";

fn main() -> ExitCode {
    let cli = Cli::parse();
    let ui = Ui::from_env();
    let store = match ConfigStore::from_env() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", ui.err(&format!("Error: {e}")));
            return ExitCode::from(1);
        }
    };

    let interrupted = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        handler_flag.store(true, Ordering::SeqCst);
    });

    let runtime = Runtime::new(SystemRunner, PathBuf::from(RUN_DIR));
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = run_cli_with_hooks(
        cli,
        &store,
        &runtime,
        &ui,
        &mut stdout,
        &mut stderr,
        Some(interrupted.as_ref()),
        &|prompt| rpassword::prompt_password(prompt),
    );
    ExitCode::from(code as u8)
}
