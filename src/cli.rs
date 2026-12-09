use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};

use crate::config::{
    AddProfileRequest, ConfigStore, FileCheck, ResolvedProfile, check_file,
    check_loose_secret_permissions, validate_profile_name,
};
use crate::runtime::{
    CommandRunner, DownOutcome, ProfileStatus, Runtime, RuntimeError, UpOutcome,
    validate_profile_files,
};
use crate::ui::Ui;

#[derive(Debug, Parser)]
#[command(name = "gvpn", about = "Multi-profile OpenVPN CLI wrapper")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage VPN profiles in config.toml
    #[command(visible_alias = "cfg")]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Start an OpenVPN profile and verify connection
    #[command(alias = "open")]
    Up {
        /// Profile name
        name: String,
        /// Seconds to wait for tunnel initialization
        #[arg(long, default_value_t = 20)]
        timeout: u64,
    },
    /// Stop one or all running OpenVPN profiles
    #[command(visible_alias = "dn", alias = "close")]
    Down(DownArgs),
    /// Show status for one or all configured profiles
    #[command(visible_alias = "st")]
    Status {
        /// Optional profile name (omit for summary table of all profiles)
        name: Option<String>,
        /// Number of recent log lines to show for single-profile status
        #[arg(long, default_value_t = 10)]
        lines: usize,
    },
    /// Generate shell completion script
    #[command(visible_alias = "comp")]
    Completions {
        /// Target shell (bash, zsh, fish, elvish, powershell)
        shell: Shell,
    },
}

#[derive(Debug, Args)]
pub struct DownArgs {
    /// Profile name to stop
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub name: Option<String>,
    /// Stop all running profiles
    #[arg(long, conflicts_with = "name")]
    pub all: bool,
    /// Force kill with SIGKILL if graceful SIGTERM times out
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ConfigAddArgs {
    /// Profile name ([a-zA-Z0-9_-]{1,64})
    pub name: String,
    /// Path to .ovpn / .conf file
    #[arg(long)]
    pub config: PathBuf,
    /// Optional CA certificate path (--ca)
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// Optional credentials file path (--auth-user-pass)
    #[arg(long = "auth")]
    pub auth_user_pass: Option<PathBuf>,
    /// Optional client certificate path (--cert)
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Optional client key path (--key)
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Optional tls-crypt key path (--tls-crypt)
    #[arg(long = "tls-crypt")]
    pub tls_crypt: Option<PathBuf>,
    /// Optional PKCS#12 (.pfx/.p12) bundle path (--pkcs12 / --pfx)
    #[arg(long, alias = "pfx")]
    pub pkcs12: Option<PathBuf>,
    /// Optional working directory (--cd); defaults to config parent dir
    #[arg(long = "working-dir")]
    pub working_dir: Option<PathBuf>,
    /// Extra raw OpenVPN arguments
    #[arg(long = "extra-arg")]
    pub extra_args: Vec<String>,
    /// Copy specified files into ~/.config/gvpn/profiles/<name>/
    #[arg(long)]
    pub copy: bool,
    /// Overwrite an existing profile
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Add or update a VPN profile
    #[command(visible_alias = "a")]
    Add(Box<ConfigAddArgs>),
    /// List configured profiles
    #[command(visible_alias = "ls")]
    List {
        /// Also list removed profile directories whose files were kept
        #[arg(short = 'a', long)]
        all: bool,
    },
    /// Show resolved paths and checks for a profile
    #[command(visible_alias = "sh")]
    Show {
        /// Profile name
        name: String,
    },
    /// Remove a profile from config.toml
    #[command(visible_alias = "rm")]
    Remove {
        /// Profile name
        name: String,
        /// Also delete ~/.config/gvpn/profiles/<name>/
        #[arg(long)]
        purge: bool,
    },
    /// Print the config root or a profile's directory path (use with `cd "$(gvpn cfg path [name])"`)
    #[command(visible_alias = "dir", alias = "p")]
    Path {
        /// Optional profile name (omit for ~/.config/gvpn)
        name: Option<String>,
    },
}

pub fn run_cli<R: CommandRunner>(
    cli: Cli,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    run_cli_with_hooks(cli, store, runtime, ui, out, err, None, &|_| {
        Ok(String::new())
    })
}

#[allow(clippy::too_many_arguments)]
pub fn run_cli_with_hooks<R: CommandRunner>(
    cli: Cli,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
    interrupted: Option<&AtomicBool>,
    prompt_pin: &dyn Fn(&str) -> std::io::Result<String>,
) -> i32 {
    match cli.command {
        Command::Config { action } => handle_config(action, store, runtime, ui, out, err),
        Command::Up { name, timeout } => handle_up(
            &name,
            timeout,
            store,
            runtime,
            ui,
            out,
            err,
            interrupted,
            prompt_pin,
        ),
        Command::Down(args) => handle_down(args, store, runtime, ui, out, err),
        Command::Status { name, lines } => {
            handle_status(name.as_deref(), lines, store, runtime, ui, out, err)
        }
        Command::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "gvpn", out);
            0
        }
    }
}

fn handle_config<R: CommandRunner>(
    action: ConfigAction,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match action {
        ConfigAction::Add(args) => {
            let ConfigAddArgs {
                name,
                config,
                ca,
                auth_user_pass,
                cert,
                key,
                tls_crypt,
                pkcs12,
                working_dir,
                extra_args,
                copy,
                force,
            } = *args;
            let req = AddProfileRequest {
                name: name.clone(),
                config,
                ca,
                auth_user_pass,
                cert,
                key,
                tls_crypt,
                pkcs12,
                working_dir,
                extra_args,
                copy,
                force,
            };
            match store.add(req) {
                Ok(profile) => {
                    let _ = writeln!(
                        out,
                        "{}",
                        ui.ok(&format!("Profile '{}' saved.", profile.name))
                    );
                    print_secret_warnings(&profile, ui, err);
                    0
                }
                Err(e) => {
                    let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                    1
                }
            }
        }
        ConfigAction::List { all } => {
            let profiles = match store.load() {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                    return 1;
                }
            };
            let orphans = if all {
                match store.orphaned_profile_dirs() {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                        return 1;
                    }
                }
            } else {
                Vec::new()
            };

            if profiles.is_empty() && orphans.is_empty() {
                let _ = writeln!(out, "{}", ui.warn("No profiles configured."));
                return 0;
            }

            for name in profiles.keys() {
                let badge = if let Some(pid) = runtime.is_running(name) {
                    format!("{} (PID: {pid})", ui.ok("RUNNING"))
                } else {
                    ui.warn("STOPPED")
                };
                let _ = writeln!(out, "{} {badge}", ui.bold(&format!("{name:<20}")));
            }
            for orphan in orphans {
                let _ = writeln!(
                    out,
                    "{} {}",
                    ui.bold(&format!("{orphan:<20}")),
                    ui.warn("REMOVED (files kept)")
                );
            }
            0
        }
        ConfigAction::Show { name } => {
            let profile = match store.get_resolved(&name) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                    return 1;
                }
            };
            let _ = writeln!(out, "{} {}", ui.bold("Profile:"), profile.name);
            print_path_line("Config:", &profile.config, ui, out);
            let _ = writeln!(
                out,
                "{} {}",
                ui.bold("Working dir:"),
                profile.working_dir.display()
            );
            if let Some(p) = &profile.ca {
                print_path_line("CA:", p, ui, out);
            }
            if let Some(p) = &profile.auth_user_pass {
                print_path_line("Auth:", p, ui, out);
            }
            if let Some(p) = &profile.cert {
                print_path_line("Cert:", p, ui, out);
            }
            if let Some(p) = &profile.key {
                print_path_line("Key:", p, ui, out);
            }
            if let Some(p) = &profile.tls_crypt {
                print_path_line("TLS-Crypt:", p, ui, out);
            }
            if let Some(p) = &profile.pkcs12 {
                print_path_line("PKCS12:", p, ui, out);
            }
            if !profile.extra_args.is_empty() {
                let _ = writeln!(
                    out,
                    "{} {}",
                    ui.bold("Extra args:"),
                    profile.extra_args.join(" ")
                );
            }
            print_secret_warnings(&profile, ui, err);
            0
        }
        ConfigAction::Remove { name, purge } => {
            if let Err(e) = validate_profile_name(&name) {
                let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                return 1;
            }
            if let Some(pid) = runtime.is_running(&name) {
                let _ = writeln!(
                    err,
                    "{}",
                    ui.err(&format!(
                        "Error: Profile '{name}' is currently running (PID: {pid}). Stop it first with 'gvpn down {name}'."
                    ))
                );
                return 1;
            }
            match store.remove(&name, purge) {
                Ok(()) => {
                    let msg = if purge {
                        format!("Profile '{name}' removed and files purged.")
                    } else {
                        format!("Profile '{name}' removed (files kept if any).")
                    };
                    let _ = writeln!(out, "{}", ui.ok(&msg));
                    0
                }
                Err(e) => {
                    let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                    1
                }
            }
        }
        ConfigAction::Path { name } => {
            if let Some(name) = name {
                if let Err(e) = validate_profile_name(&name) {
                    let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                    return 1;
                }
                let _ = writeln!(out, "{}", store.profile_dir(&name).display());
            } else {
                let _ = writeln!(out, "{}", store.root().display());
            }
            0
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_up<R: CommandRunner>(
    name: &str,
    timeout: u64,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
    interrupted: Option<&AtomicBool>,
    prompt_pin: &dyn Fn(&str) -> std::io::Result<String>,
) -> i32 {
    let profile = match store.get_resolved(name) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
            return 1;
        }
    };

    if let Some(pid) = runtime.is_running(name) {
        let _ = writeln!(
            out,
            "{}",
            ui.warn(&format!("VPN '{name}' is already running (PID: {pid})."))
        );
        return 0;
    }

    match validate_profile_files(&profile) {
        Ok(unreadable) => {
            for path in unreadable {
                let _ = writeln!(
                    err,
                    "{}",
                    ui.ewarn(&format!(
                        "Note: '{}' is unreadable as non-root; delegating check to sudo openvpn.",
                        path.display()
                    ))
                );
            }
        }
        Err(e) => {
            let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
            return 1;
        }
    }

    print_secret_warnings(&profile, ui, err);

    let askpass_pin = if profile.pkcs12.is_some() {
        let prompt = format!("Enter PIN for '{name}' PKCS#12 certificate: ");
        match prompt_pin(&prompt) {
            Ok(pin) => Some(pin),
            Err(e) => {
                let _ = writeln!(err, "{}", ui.err(&format!("Error reading PIN: {e}")));
                return 130;
            }
        }
    } else {
        None
    };

    let _ = writeln!(
        out,
        "{}",
        ui.info(&format!("Starting OpenVPN for '{name}'..."))
    );
    let _ = out.flush();

    let mut verifying_started = false;
    let mut on_tick = || {
        if !verifying_started {
            let _ = write!(out, "{}", ui.info("Verifying connection"));
            verifying_started = true;
        }
        let _ = write!(out, "{}", ui.info("."));
        let _ = out.flush();
    };

    match runtime.up_with_options(
        &profile,
        Duration::from_secs(timeout),
        askpass_pin.as_deref(),
        interrupted,
        &mut on_tick,
    ) {
        Ok(UpOutcome::AlreadyRunning { pid }) => {
            if verifying_started {
                let _ = writeln!(out);
            }
            let _ = writeln!(
                out,
                "{}",
                ui.warn(&format!("VPN '{name}' is already running (PID: {pid})."))
            );
            0
        }
        Ok(UpOutcome::Connected {
            pid,
            device,
            interface,
        }) => {
            if verifying_started {
                let _ = writeln!(out, " {}", ui.ok("Success!"));
            }
            let mut details = format!("VPN '{name}' connected (PID: {pid}");
            if let Some(iface) = interface {
                let ips = if iface.addresses.is_empty() {
                    iface.state
                } else {
                    iface.addresses.join(", ")
                };
                details.push_str(&format!(", {}: {ips}", iface.name));
            } else if let Some(dev) = device {
                details.push_str(&format!(", {dev}"));
            }
            details.push(')');
            let _ = writeln!(out, "{}", ui.ok(&details));
            0
        }
        Err(RuntimeError::Interrupted { .. }) => {
            if verifying_started {
                let _ = writeln!(out);
            }
            let _ = writeln!(
                err,
                "{}",
                ui.ewarn(&format!("Interrupted; stopped OpenVPN for '{name}'."))
            );
            130
        }
        Err(RuntimeError::ConnectionFailed {
            reason,
            log_snippet,
            ..
        }) => {
            if verifying_started {
                let _ = writeln!(out);
            }
            let _ = writeln!(err, "{}", ui.err(&format!("Connection failed: {reason}")));
            if !log_snippet.is_empty() {
                let _ = writeln!(err, "{}", ui.ewarn("--- OpenVPN Log Snippet ---"));
                for line in log_snippet {
                    let _ = writeln!(err, "{line}");
                }
                let _ = writeln!(err, "{}", ui.ewarn("---------------------------"));
            }
            1
        }
        Err(e) => {
            if verifying_started {
                let _ = writeln!(out);
            }
            let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
            1
        }
    }
}

fn handle_down<R: CommandRunner>(
    args: DownArgs,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if args.all {
        let profiles = match store.load() {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
                return 1;
            }
        };
        let running: Vec<String> = profiles
            .keys()
            .filter(|name| runtime.is_running(name).is_some())
            .cloned()
            .collect();
        if running.is_empty() {
            let _ = writeln!(out, "{}", ui.warn("No VPN profiles are currently running."));
            return 0;
        }
        let mut exit_code = 0;
        for name in running {
            if stop_one(&name, args.force, runtime, ui, out, err) != 0 {
                exit_code = 1;
            }
        }
        return exit_code;
    }

    let name = args.name.expect("clap enforces name when --all is absent");
    if let Err(e) = validate_profile_name(&name) {
        let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
        return 1;
    }
    stop_one(&name, args.force, runtime, ui, out, err)
}

fn stop_one<R: CommandRunner>(
    name: &str,
    force: bool,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match runtime.down(name, force) {
        Ok(DownOutcome::NotRunning) => {
            let _ = writeln!(out, "{}", ui.warn(&format!("VPN '{name}' is not running.")));
            0
        }
        Ok(DownOutcome::Stopped { pid, forced }) => {
            let msg = if forced {
                format!("VPN '{name}' (PID: {pid}) force-stopped.")
            } else {
                format!("VPN '{name}' (PID: {pid}) stopped cleanly.")
            };
            let _ = writeln!(out, "{}", ui.ok(&msg));
            0
        }
        Err(e) => {
            let _ = writeln!(err, "{}", ui.ewarn(&format!("Warning: {e}")));
            1
        }
    }
}

fn handle_status<R: CommandRunner>(
    name: Option<&str>,
    lines: usize,
    store: &ConfigStore,
    runtime: &Runtime<R>,
    ui: &Ui,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if let Some(name) = name {
        if let Err(e) = store.get_resolved(name) {
            let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
            return 1;
        }
        let st = runtime.status(name, lines);
        print_single_status(&st, ui, out);
        return 0;
    }

    let profiles = match store.load() {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "{}", ui.err(&format!("Error: {e}")));
            return 1;
        }
    };
    if profiles.is_empty() {
        let _ = writeln!(out, "{}", ui.warn("No profiles configured."));
        return 0;
    }

    let _ = writeln!(
        out,
        "{}",
        ui.bold(&format!(
            "{:<18} {:<10} {:<8} {:<10} {}",
            "PROFILE", "STATUS", "PID", "INTERFACE", "IP"
        ))
    );
    for profile_name in profiles.keys() {
        let st = runtime.status(profile_name, 0);
        let status_str = if st.pid.is_some() {
            ui.ok(&format!("{:<10}", "RUNNING"))
        } else {
            ui.warn(&format!("{:<10}", "STOPPED"))
        };
        let pid_str = st
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let dev_str = st.device.as_deref().unwrap_or("-");
        let ip_str = st
            .interface
            .as_ref()
            .filter(|i| !i.addresses.is_empty())
            .map(|i| i.addresses.join(", "))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "{:<18} {} {:<8} {:<10} {}",
            profile_name, status_str, pid_str, dev_str, ip_str
        );
    }
    0
}

fn print_single_status(st: &ProfileStatus, ui: &Ui, out: &mut dyn Write) {
    let Some(pid) = st.pid else {
        let _ = writeln!(out, "Status: {}", ui.warn("STOPPED"));
        return;
    };
    let _ = writeln!(out, "Status: {} (PID: {pid})", ui.ok("RUNNING"));
    if let Some(iface) = &st.interface {
        let ips = if iface.addresses.is_empty() {
            iface.state.clone()
        } else {
            format!("{} {}", iface.state, iface.addresses.join(" "))
        };
        let _ = writeln!(out, "{} {} {ips}", ui.bold("Interface:"), iface.name);
    } else if let Some(dev) = &st.device {
        let _ = writeln!(out, "{} {dev}", ui.bold("Interface:"));
    }

    if st.recent_logs.is_empty() {
        let _ = writeln!(out, "{}", ui.warn("No recent log output available."));
    } else {
        let _ = writeln!(out, "{}", ui.info("--- Recent Log Output ---"));
        for line in &st.recent_logs {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out, "{}", ui.info("-------------------------"));
    }
}

fn print_path_line(label: &str, path: &std::path::Path, ui: &Ui, out: &mut dyn Write) {
    let suffix = match check_file(path) {
        FileCheck::Ok => String::new(),
        FileCheck::Missing => format!(" {}", ui.warn("(missing)")),
        FileCheck::PermissionDenied => format!(" {}", ui.warn("(unreadable as non-root)")),
    };
    let _ = writeln!(out, "{} {}{suffix}", ui.bold(label), path.display());
}

fn print_secret_warnings(profile: &ResolvedProfile, ui: &Ui, err: &mut dyn Write) {
    for (path, mode) in check_loose_secret_permissions(profile) {
        let _ = writeln!(
            err,
            "{}",
            ui.ewarn(&format!(
                "Warning: '{}' has permissions {:04o}; consider 'chmod 600'.",
                path.display(),
                mode
            ))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::CmdOutput;
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::fs;
    use std::time::Duration;
    use tempfile::TempDir;

    struct StubRunner {
        running_pids: RefCell<HashSet<u32>>,
        ip_output: String,
    }

    impl StubRunner {
        fn new() -> Self {
            Self {
                running_pids: RefCell::new(HashSet::new()),
                ip_output: "tun0 UNKNOWN 10.8.0.2/24\n".to_string(),
            }
        }
    }

    impl CommandRunner for StubRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            if program == "sudo"
                && args.first().map(String::as_str) == Some("kill")
                && let Some(pid) = args.get(2).and_then(|s| s.parse::<u32>().ok())
            {
                self.running_pids.borrow_mut().remove(&pid);
            }
            if program == "sudo"
                && args.first().map(String::as_str) == Some("rm")
                && let Some(p) = args.last()
            {
                let _ = fs::remove_file(p);
            }
            if program == "ip" {
                return Ok(CmdOutput {
                    success: true,
                    stdout: self.ip_output.clone(),
                    stderr: String::new(),
                });
            }
            Ok(CmdOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }

        fn is_openvpn_running(&self, pid: u32) -> bool {
            self.running_pids.borrow().contains(&pid)
        }

        fn sleep(&self, _duration: Duration) {}
    }

    fn exec(args: &[&str], store: &ConfigStore, rt: &Runtime<StubRunner>) -> (i32, String, String) {
        let cli = Cli::try_parse_from(args).expect("CLI should parse");
        let ui = Ui::with_color(false, false);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(cli, store, rt, &ui, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn config_add_list_show_remove_and_list_all_orphans() {
        let src = TempDir::new().unwrap();
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let ovpn = src.path().join("huracan.ovpn");
        let ca = src.path().join("ca.crt");
        let pass = src.path().join("pass.txt");
        for f in [&ovpn, &ca, &pass] {
            fs::write(f, "dummy").unwrap();
        }

        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let (code, _, err) = exec(
            &[
                "gvpn",
                "config",
                "add",
                "huracan",
                "--config",
                ovpn.to_str().unwrap(),
                "--ca",
                ca.to_str().unwrap(),
                "--auth",
                pass.to_str().unwrap(),
                "--copy",
            ],
            &store,
            &rt,
        );
        assert_eq!(code, 0, "stderr: {err}");

        let (code, out, _) = exec(&["gvpn", "config", "list"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("huracan"));
        assert!(out.contains("STOPPED"));

        let (code, out, _) = exec(&["gvpn", "config", "show", "huracan"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("huracan.ovpn"));

        let (code, _, _) = exec(&["gvpn", "config", "remove", "huracan"], &store, &rt);
        assert_eq!(code, 0);
        assert!(store.profile_dir("huracan").exists());

        let (code, out, _) = exec(&["gvpn", "config", "list"], &store, &rt);
        assert_eq!(code, 0);
        assert!(!out.contains("huracan"));

        let (code, out, _) = exec(&["gvpn", "config", "list", "-a"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("huracan"));
        assert!(out.contains("REMOVED (files kept)"));
    }

    #[test]
    fn config_remove_refuses_when_profile_is_running() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        store
            .add(AddProfileRequest {
                name: "serpro".into(),
                config: PathBuf::from("/etc/openvpn/client/serpro.conf"),
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: false,
                force: false,
            })
            .unwrap();

        fs::write(run.path().join("serpro.pid"), "200\n").unwrap();
        let runner = StubRunner::new();
        runner.running_pids.borrow_mut().insert(200);
        let rt =
            Runtime::with_poll_interval(runner, run.path().to_path_buf(), Duration::from_millis(1));

        let (code, _, err) = exec(&["gvpn", "config", "remove", "serpro"], &store, &rt);
        assert_ne!(code, 0);
        assert!(err.contains("gvpn down serpro"));
    }

    #[test]
    fn status_all_prints_summary_table_for_multiple_profiles() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        for name in ["huracan", "serpro"] {
            store
                .add(AddProfileRequest {
                    name: name.into(),
                    config: PathBuf::from(format!("{name}.ovpn")),
                    ca: None,
                    auth_user_pass: None,
                    cert: None,
                    key: None,
                    tls_crypt: None,
                    pkcs12: None,
                    working_dir: None,
                    extra_args: vec![],
                    copy: false,
                    force: false,
                })
                .unwrap();
        }

        fs::write(run.path().join("huracan.pid"), "101\n").unwrap();
        fs::write(
            run.path().join("huracan.log"),
            "TUN/TAP device tun0 opened\nInitialization Sequence Completed\n",
        )
        .unwrap();
        let runner = StubRunner::new();
        runner.running_pids.borrow_mut().insert(101);
        let rt =
            Runtime::with_poll_interval(runner, run.path().to_path_buf(), Duration::from_millis(1));

        let (code, out, _) = exec(&["gvpn", "status"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("huracan"));
        assert!(out.contains("RUNNING"));
        assert!(out.contains("10.8.0.2/24"));
        assert!(out.contains("serpro"));
        assert!(out.contains("STOPPED"));
    }

    #[test]
    fn down_all_stops_only_running_profiles() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        for name in ["huracan", "serpro"] {
            store
                .add(AddProfileRequest {
                    name: name.into(),
                    config: PathBuf::from(format!("{name}.ovpn")),
                    ca: None,
                    auth_user_pass: None,
                    cert: None,
                    key: None,
                    tls_crypt: None,
                    pkcs12: None,
                    working_dir: None,
                    extra_args: vec![],
                    copy: false,
                    force: false,
                })
                .unwrap();
        }

        fs::write(run.path().join("huracan.pid"), "101\n").unwrap();
        let runner = StubRunner::new();
        runner.running_pids.borrow_mut().insert(101);
        let rt =
            Runtime::with_poll_interval(runner, run.path().to_path_buf(), Duration::from_millis(1));

        let (code, out, _) = exec(&["gvpn", "down", "--all"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("huracan"));
        assert!(rt.is_running("huracan").is_none());
    }

    #[test]
    fn down_requires_name_or_all() {
        assert!(Cli::try_parse_from(["gvpn", "down"]).is_err());
        assert!(Cli::try_parse_from(["gvpn", "down", "huracan", "--all"]).is_err());
    }

    #[test]
    fn down_and_remove_reject_traversal_profile_names() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let (code, _, err) = exec(&["gvpn", "down", "../evil"], &store, &rt);
        assert_ne!(code, 0);
        assert!(err.contains("invalid profile name"));

        let (code, _, err) = exec(&["gvpn", "config", "remove", "../evil"], &store, &rt);
        assert_ne!(code, 0);
        assert!(err.contains("invalid profile name"));
    }

    #[test]
    fn up_does_not_print_starting_when_already_running() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let ovpn = cfg.path().join("huracan.ovpn");
        fs::write(&ovpn, "client\n").unwrap();

        let store = ConfigStore::new(cfg.path().to_path_buf());
        store
            .add(AddProfileRequest {
                name: "huracan".into(),
                config: ovpn,
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: false,
                force: false,
            })
            .unwrap();

        fs::write(run.path().join("huracan.pid"), "555\n").unwrap();
        let runner = StubRunner::new();
        runner.running_pids.borrow_mut().insert(555);
        let rt =
            Runtime::with_poll_interval(runner, run.path().to_path_buf(), Duration::from_millis(1));

        let (code, out, _) = exec(&["gvpn", "up", "huracan"], &store, &rt);
        assert_eq!(code, 0);
        assert!(!out.contains("Starting OpenVPN"));
        assert!(!out.contains("Verifying connection"));
        assert!(out.contains("already running"));
    }

    #[test]
    fn colored_status_table_pads_before_ansi_codes() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        store
            .add(AddProfileRequest {
                name: "huracan".into(),
                config: PathBuf::from("huracan.ovpn"),
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: false,
                force: false,
            })
            .unwrap();

        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let cli = Cli::try_parse_from(["gvpn", "status"]).unwrap();
        let ui = Ui::with_color(true, true);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(cli, &store, &rt, &ui, &mut out, &mut err);
        assert_eq!(code, 0);
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains(&ui.warn(&format!("{:<10}", "STOPPED"))));
    }

    #[test]
    fn command_aliases_parse_and_execute() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let (code, _, err) = exec(
            &["gvpn", "cfg", "a", "work", "--config", "work.ovpn"],
            &store,
            &rt,
        );
        assert_eq!(code, 0, "stderr: {err}");

        let (code, out, _) = exec(&["gvpn", "cfg", "ls"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("work"));

        let (code, out, _) = exec(&["gvpn", "cfg", "sh", "work"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("work.ovpn"));

        let (code, out, _) = exec(&["gvpn", "st"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("work"));

        let (code, out, _) = exec(&["gvpn", "dn", "work"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("not running"));

        let (code, _, _) = exec(&["gvpn", "cfg", "rm", "work"], &store, &rt);
        assert_eq!(code, 0);
    }

    #[test]
    fn config_path_prints_root_or_profile_dir_and_rejects_invalid_names() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let (code, out, _) = exec(&["gvpn", "cfg", "path"], &store, &rt);
        assert_eq!(code, 0);
        assert_eq!(out.trim(), cfg.path().to_string_lossy());

        let (code, out, _) = exec(&["gvpn", "cfg", "dir", "work"], &store, &rt);
        assert_eq!(code, 0);
        assert_eq!(
            out.trim(),
            cfg.path().join("profiles").join("work").to_string_lossy()
        );

        let (code, _, err) = exec(&["gvpn", "cfg", "path", "../evil"], &store, &rt);
        assert_ne!(code, 0);
        assert!(err.contains("invalid profile name"));
    }

    #[test]
    fn completions_generates_shell_scripts() {
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        for shell in ["bash", "zsh", "fish"] {
            let (code, out, err) = exec(&["gvpn", "completions", shell], &store, &rt);
            assert_eq!(code, 0, "shell={shell}, stderr={err}");
            assert!(out.contains("gvpn"), "shell={shell} output missing gvpn");
        }
    }

    #[test]
    fn config_add_accepts_pfx_alias_and_show_displays_pkcs12() {
        let src = TempDir::new().unwrap();
        let cfg = TempDir::new().unwrap();
        let run = TempDir::new().unwrap();
        let conf = src.path().join("serpro.conf");
        let pfx = src.path().join("client.pfx");
        fs::write(&conf, "client\n").unwrap();
        fs::write(&pfx, "pfx").unwrap();

        let store = ConfigStore::new(cfg.path().to_path_buf());
        let rt = Runtime::with_poll_interval(
            StubRunner::new(),
            run.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let (code, _, err) = exec(
            &[
                "gvpn",
                "cfg",
                "a",
                "serpro",
                "--config",
                conf.to_str().unwrap(),
                "--pfx",
                pfx.to_str().unwrap(),
                "--copy",
            ],
            &store,
            &rt,
        );
        assert_eq!(code, 0, "stderr: {err}");

        let (code, out, _) = exec(&["gvpn", "cfg", "sh", "serpro"], &store, &rt);
        assert_eq!(code, 0);
        assert!(out.contains("PKCS12:"));
        assert!(out.contains("client.pfx"));
    }
}
