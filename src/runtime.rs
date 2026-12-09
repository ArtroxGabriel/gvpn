use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::config::{FileCheck, ResolvedProfile, check_file, validate_profile_name};
use crate::net::{InterfaceInfo, parse_ip_brief};
use crate::openvpn::{
    LogState, build_openvpn_args_with_askpass, extract_tun_device, parse_log_state, tail_lines,
};
use crate::process::{is_openvpn_pid, read_pid_file};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const FORCE_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const FAILURE_LOG_SNIPPET_LINES: usize = 15;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid profile name '{0}': use 1-64 characters from [a-zA-Z0-9_-]")]
    InvalidProfileName(String),
    #[error("required file not found: '{0}'")]
    MissingFile(PathBuf),
    #[error("command '{command}' failed: {detail}")]
    CommandFailed { command: String, detail: String },
    #[error("connection failed for '{profile}': {reason}")]
    ConnectionFailed {
        profile: String,
        reason: String,
        log_snippet: Vec<String>,
    },
    #[error(
        "VPN process for '{profile}' (PID: {pid}) did not terminate gracefully. Use 'gvpn down {profile} -f' to force kill."
    )]
    TerminateTimeout { profile: String, pid: u32 },
    #[error("failed to force-stop VPN process for '{profile}' (PID: {pid})")]
    ForceStopFailed { profile: String, pid: u32 },
    #[error("interrupted while connecting '{profile}'")]
    Interrupted { profile: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub trait CommandRunner {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput>;
    fn run_interactive(&self, program: &str, args: &[String]) -> std::io::Result<bool> {
        self.run(program, args).map(|o| o.success)
    }
    fn is_openvpn_running(&self, pid: u32) -> bool;
    fn sleep(&self, duration: Duration);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CmdOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_interactive(&self, program: &str, args: &[String]) -> std::io::Result<bool> {
        let status = Command::new(program).args(args).status()?;
        Ok(status.success())
    }

    fn is_openvpn_running(&self, pid: u32) -> bool {
        is_openvpn_pid(pid)
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpOutcome {
    AlreadyRunning {
        pid: u32,
    },
    Connected {
        pid: u32,
        device: Option<String>,
        interface: Option<InterfaceInfo>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownOutcome {
    NotRunning,
    Stopped { pid: u32, forced: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileStatus {
    pub name: String,
    pub pid: Option<u32>,
    pub device: Option<String>,
    pub interface: Option<InterfaceInfo>,
    pub recent_logs: Vec<String>,
}

pub struct Runtime<R: CommandRunner> {
    runner: R,
    run_dir: PathBuf,
    poll_interval: Duration,
}

impl<R: CommandRunner> Runtime<R> {
    pub fn new(runner: R, run_dir: PathBuf) -> Self {
        Self {
            runner,
            run_dir,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    pub fn with_poll_interval(runner: R, run_dir: PathBuf, poll_interval: Duration) -> Self {
        Self {
            runner,
            run_dir,
            poll_interval,
        }
    }

    pub fn pid_file(&self, name: &str) -> PathBuf {
        self.run_dir.join(format!("{name}.pid"))
    }

    pub fn log_file(&self, name: &str) -> PathBuf {
        self.run_dir.join(format!("{name}.log"))
    }

    pub fn is_running(&self, name: &str) -> Option<u32> {
        if validate_profile_name(name).is_err() {
            return None;
        }
        let pid = read_pid_file(&self.pid_file(name)).ok().flatten()?;
        if self.runner.is_openvpn_running(pid) {
            Some(pid)
        } else {
            None
        }
    }

    pub fn up(
        &self,
        profile: &ResolvedProfile,
        timeout: Duration,
        on_tick: &mut dyn FnMut(),
    ) -> Result<UpOutcome, RuntimeError> {
        self.up_with_options(profile, timeout, None, None, on_tick)
    }

    pub fn up_with_options(
        &self,
        profile: &ResolvedProfile,
        timeout: Duration,
        askpass_pin: Option<&str>,
        interrupted: Option<&AtomicBool>,
        on_tick: &mut dyn FnMut(),
    ) -> Result<UpOutcome, RuntimeError> {
        validate_profile_name(&profile.name)
            .map_err(|_| RuntimeError::InvalidProfileName(profile.name.clone()))?;
        validate_profile_files(profile)?;

        if let Some(pid) = self.is_running(&profile.name) {
            return Ok(UpOutcome::AlreadyRunning { pid });
        }

        self.ensure_run_dir()?;

        let pid_path = self.pid_file(&profile.name);
        let log_path = self.log_file(&profile.name);
        self.sudo_rm_f(&pid_path)?;
        self.sudo_rm_f(&log_path)?;

        let askpass_file = match askpass_pin {
            Some(pin) => Some(SecretTempFile::create(pin)?),
            None => None,
        };

        // Pre-create readable log file before launching OpenVPN so polling never races
        // against root-only 0600 file creation.
        let install_log = self.runner.run(
            "sudo",
            &[
                "install".to_string(),
                "-m".to_string(),
                "644".to_string(),
                "/dev/null".to_string(),
                log_path.to_string_lossy().into_owned(),
            ],
        )?;
        if !install_log.success {
            return Err(RuntimeError::CommandFailed {
                command: "sudo install -m 644".to_string(),
                detail: install_log.stderr.trim().to_string(),
            });
        }

        let mut openvpn_cmd = vec!["openvpn".to_string()];
        openvpn_cmd.extend(build_openvpn_args_with_askpass(
            profile,
            &pid_path,
            &log_path,
            askpass_file.as_ref().map(SecretTempFile::path),
        ));
        // Run interactively with inherited TTY so sudo password prompts work cleanly.
        let launched = self.runner.run_interactive("sudo", &openvpn_cmd)?;
        if !launched {
            let snippet = self.read_log_tail(&log_path, FAILURE_LOG_SNIPPET_LINES);
            if !snippet.is_empty() {
                return Err(RuntimeError::ConnectionFailed {
                    profile: profile.name.clone(),
                    reason: "OpenVPN failed to start (check PIN or config)".to_string(),
                    log_snippet: snippet,
                });
            }
            return Err(RuntimeError::CommandFailed {
                command: "sudo openvpn".to_string(),
                detail: "process exited with non-zero status".to_string(),
            });
        }

        let step_ms = self.poll_interval.as_millis().max(1);
        let max_ticks = (timeout.as_millis() / step_ms).max(1);
        let mut observed_pid: Option<u32> = None;

        for tick in 0..max_ticks {
            if interrupted.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                self.cleanup_failed_launch(&profile.name, observed_pid, true);
                return Err(RuntimeError::Interrupted {
                    profile: profile.name.clone(),
                });
            }

            if observed_pid.is_none() {
                observed_pid = read_pid_file(&pid_path).ok().flatten();
            }

            if let Some(pid) = observed_pid
                && !self.runner.is_openvpn_running(pid)
            {
                let snippet = self.read_log_tail(&log_path, FAILURE_LOG_SNIPPET_LINES);
                let _ = self.sudo_rm_f(&pid_path);
                return Err(RuntimeError::ConnectionFailed {
                    profile: profile.name.clone(),
                    reason: "OpenVPN process exited unexpectedly".to_string(),
                    log_snippet: snippet,
                });
            }

            if let Some(log_contents) = self.read_log_contents(&log_path) {
                match parse_log_state(&log_contents) {
                    LogState::Connected { device } => {
                        let pid = observed_pid
                            .or_else(|| read_pid_file(&pid_path).ok().flatten())
                            .unwrap_or(0);
                        let interface = device
                            .as_deref()
                            .and_then(|dev| self.inspect_interface(dev));
                        return Ok(UpOutcome::Connected {
                            pid,
                            device,
                            interface,
                        });
                    }
                    LogState::Failed { reason } => {
                        self.cleanup_failed_launch(&profile.name, observed_pid, false);
                        let snippet = self.read_log_tail(&log_path, FAILURE_LOG_SNIPPET_LINES);
                        return Err(RuntimeError::ConnectionFailed {
                            profile: profile.name.clone(),
                            reason,
                            log_snippet: snippet,
                        });
                    }
                    LogState::Connecting { .. } => {}
                }
            }

            if tick > 0 && tick % 4 == 0 {
                on_tick();
            }
            if interrupted.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                self.cleanup_failed_launch(&profile.name, observed_pid, true);
                return Err(RuntimeError::Interrupted {
                    profile: profile.name.clone(),
                });
            }
            self.runner.sleep(self.poll_interval);
        }

        self.cleanup_failed_launch(&profile.name, observed_pid, false);
        let snippet = self.read_log_tail(&log_path, FAILURE_LOG_SNIPPET_LINES);
        Err(RuntimeError::ConnectionFailed {
            profile: profile.name.clone(),
            reason: format!("timed out after {}s waiting for tunnel", timeout.as_secs()),
            log_snippet: snippet,
        })
    }

    pub fn down(&self, name: &str, force: bool) -> Result<DownOutcome, RuntimeError> {
        validate_profile_name(name)
            .map_err(|_| RuntimeError::InvalidProfileName(name.to_string()))?;
        let Some(pid) = self.is_running(name) else {
            return Ok(DownOutcome::NotRunning);
        };

        let pid_path = self.pid_file(name);
        self.send_signal(pid, "-TERM")?;
        if self.await_exit(pid, GRACEFUL_STOP_TIMEOUT) {
            let _ = self.sudo_rm_f(&pid_path);
            return Ok(DownOutcome::Stopped { pid, forced: false });
        }

        if force {
            self.send_signal(pid, "-KILL")?;
            if self.await_exit(pid, FORCE_STOP_TIMEOUT) {
                let _ = self.sudo_rm_f(&pid_path);
                return Ok(DownOutcome::Stopped { pid, forced: true });
            }
            return Err(RuntimeError::ForceStopFailed {
                profile: name.to_string(),
                pid,
            });
        }

        Err(RuntimeError::TerminateTimeout {
            profile: name.to_string(),
            pid,
        })
    }

    pub fn status(&self, name: &str, log_lines: usize) -> ProfileStatus {
        let Some(pid) = self.is_running(name) else {
            return ProfileStatus {
                name: name.to_string(),
                pid: None,
                device: None,
                interface: None,
                recent_logs: Vec::new(),
            };
        };

        let log_path = self.log_file(name);
        let log_contents = self.read_log_contents(&log_path);
        let device = log_contents.as_deref().and_then(extract_tun_device);
        let interface = device
            .as_deref()
            .and_then(|dev| self.inspect_interface(dev));
        let recent_logs = match log_contents {
            Some(contents) => tail_lines(&contents, log_lines)
                .into_iter()
                .map(str::to_string)
                .collect(),
            None => self.read_log_tail(&log_path, log_lines),
        };

        ProfileStatus {
            name: name.to_string(),
            pid: Some(pid),
            device,
            interface,
            recent_logs,
        }
    }

    fn ensure_run_dir(&self) -> Result<(), RuntimeError> {
        if self.run_dir.is_dir() {
            return Ok(());
        }
        let out = self.runner.run(
            "sudo",
            &[
                "install".to_string(),
                "-d".to_string(),
                "-m".to_string(),
                "755".to_string(),
                self.run_dir.to_string_lossy().into_owned(),
            ],
        )?;
        if !out.success {
            return Err(RuntimeError::CommandFailed {
                command: "sudo install -d".to_string(),
                detail: out.stderr.trim().to_string(),
            });
        }
        Ok(())
    }

    fn sudo_rm_f(&self, path: &Path) -> Result<(), RuntimeError> {
        let out = self.runner.run(
            "sudo",
            &[
                "rm".to_string(),
                "-f".to_string(),
                path.to_string_lossy().into_owned(),
            ],
        )?;
        if !out.success {
            return Err(RuntimeError::CommandFailed {
                command: "sudo rm -f".to_string(),
                detail: out.stderr.trim().to_string(),
            });
        }
        Ok(())
    }

    fn send_signal(&self, pid: u32, signal: &str) -> Result<(), RuntimeError> {
        let out = self.runner.run(
            "sudo",
            &["kill".to_string(), signal.to_string(), pid.to_string()],
        )?;
        if !out.success && self.runner.is_openvpn_running(pid) {
            return Err(RuntimeError::CommandFailed {
                command: format!("sudo kill {signal}"),
                detail: out.stderr.trim().to_string(),
            });
        }
        Ok(())
    }

    fn await_exit(&self, pid: u32, timeout: Duration) -> bool {
        let step_ms = self.poll_interval.as_millis().max(1);
        let max_ticks = (timeout.as_millis() / step_ms).max(1);
        for _ in 0..max_ticks {
            if !self.runner.is_openvpn_running(pid) {
                return true;
            }
            self.runner.sleep(self.poll_interval);
        }
        !self.runner.is_openvpn_running(pid)
    }

    fn cleanup_failed_launch(&self, name: &str, observed_pid: Option<u32>, force_fallback: bool) {
        let pid = observed_pid.or_else(|| self.is_running(name));
        if let Some(pid) = pid
            && self.runner.is_openvpn_running(pid)
        {
            let _ = self.send_signal(pid, "-TERM");
            let grace = if force_fallback {
                FORCE_STOP_TIMEOUT
            } else {
                GRACEFUL_STOP_TIMEOUT
            };
            if !self.await_exit(pid, grace) && force_fallback {
                let _ = self.send_signal(pid, "-KILL");
                let _ = self.await_exit(pid, FORCE_STOP_TIMEOUT);
            }
        }
        let _ = self.sudo_rm_f(&self.pid_file(name));
    }

    fn inspect_interface(&self, dev: &str) -> Option<InterfaceInfo> {
        let out = self
            .runner
            .run(
                "ip",
                &[
                    "-brief".to_string(),
                    "addr".to_string(),
                    "show".to_string(),
                    "dev".to_string(),
                    dev.to_string(),
                ],
            )
            .ok()?;
        if !out.success {
            return None;
        }
        parse_ip_brief(&out.stdout)
    }

    fn read_log_contents(&self, log_path: &Path) -> Option<String> {
        match fs::read_to_string(log_path) {
            Ok(contents) => Some(contents),
            Err(err) if err.kind() == ErrorKind::PermissionDenied => None,
            Err(_) => None,
        }
    }

    fn read_log_tail(&self, log_path: &Path, lines: usize) -> Vec<String> {
        if lines == 0 {
            return Vec::new();
        }
        if let Ok(contents) = fs::read_to_string(log_path) {
            return tail_lines(&contents, lines)
                .into_iter()
                .map(str::to_string)
                .collect();
        }
        if let Ok(out) = self.runner.run(
            "sudo",
            &[
                "tail".to_string(),
                "-n".to_string(),
                lines.to_string(),
                log_path.to_string_lossy().into_owned(),
            ],
        ) && out.success
        {
            return out.stdout.lines().map(str::to_string).collect();
        }
        Vec::new()
    }
}

pub fn validate_profile_files(profile: &ResolvedProfile) -> Result<Vec<PathBuf>, RuntimeError> {
    let mut paths: Vec<&Path> = vec![profile.config.as_path()];
    for opt in [
        &profile.ca,
        &profile.auth_user_pass,
        &profile.cert,
        &profile.key,
        &profile.tls_crypt,
        &profile.pkcs12,
    ]
    .into_iter()
    .flatten()
    {
        paths.push(opt.as_path());
    }

    let mut unreadable = Vec::new();
    for path in paths {
        match check_file(path) {
            FileCheck::Ok => {}
            FileCheck::PermissionDenied => unreadable.push(path.to_path_buf()),
            FileCheck::Missing => return Err(RuntimeError::MissingFile(path.to_path_buf())),
        }
    }
    Ok(unreadable)
}

/// Temporary `0600` file for passing a PKCS#12 PIN via OpenVPN `--askpass`.
/// Overwrites contents with zeros and unlinks on drop.
struct SecretTempFile {
    path: PathBuf,
    len: usize,
}

impl SecretTempFile {
    fn create(secret: &str) -> std::io::Result<Self> {
        let content = format!("{secret}\n");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("gvpn-askpass-{}-{nanos}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(Self {
            path,
            len: content.len(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SecretTempFile {
    fn drop(&mut self) {
        if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
            let _ = file.write_all(&vec![0u8; self.len]);
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    struct FakeRunner {
        commands: RefCell<Vec<(String, Vec<String>)>>,
        interactive_commands: RefCell<Vec<(String, Vec<String>)>>,
        observed_askpass_path: RefCell<Option<PathBuf>>,
        observed_askpass_content: RefCell<Option<String>>,
        observed_askpass_mode: RefCell<Option<u32>>,
        running_pids: RefCell<HashSet<u32>>,
        ignore_sigterm: RefCell<bool>,
        fail_sudo_kill: RefCell<bool>,
        launch_pid: u32,
        launch_log: RefCell<String>,
        ip_output: RefCell<String>,
    }

    impl FakeRunner {
        fn new(launch_pid: u32, launch_log: &str) -> Self {
            Self {
                commands: RefCell::new(Vec::new()),
                interactive_commands: RefCell::new(Vec::new()),
                observed_askpass_path: RefCell::new(None),
                observed_askpass_content: RefCell::new(None),
                observed_askpass_mode: RefCell::new(None),
                running_pids: RefCell::new(HashSet::new()),
                ignore_sigterm: RefCell::new(false),
                fail_sudo_kill: RefCell::new(false),
                launch_pid,
                launch_log: RefCell::new(launch_log.to_string()),
                ip_output: RefCell::new(
                    "tun1             UNKNOWN        10.8.0.14/24\n".to_string(),
                ),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            self.commands
                .borrow_mut()
                .push((program.to_string(), args.to_vec()));

            if program == "sudo" && args.first().map(String::as_str) == Some("openvpn") {
                if let Some(pos) = args.iter().position(|a| a == "--writepid")
                    && let Some(pid_path) = args.get(pos + 1)
                {
                    fs::write(pid_path, format!("{}\n", self.launch_pid))?;
                }
                if let Some(pos) = args.iter().position(|a| a == "--log")
                    && let Some(log_path) = args.get(pos + 1)
                {
                    fs::write(log_path, self.launch_log.borrow().as_str())?;
                }
                if let Some(pos) = args.iter().position(|a| a == "--askpass")
                    && let Some(askpass_path) = args.get(pos + 1)
                {
                    let p = PathBuf::from(askpass_path);
                    *self.observed_askpass_content.borrow_mut() = fs::read_to_string(&p).ok();
                    *self.observed_askpass_mode.borrow_mut() = fs::metadata(&p)
                        .ok()
                        .map(|m| m.permissions().mode() & 0o777);
                    *self.observed_askpass_path.borrow_mut() = Some(p);
                }
                self.running_pids.borrow_mut().insert(self.launch_pid);
                return Ok(CmdOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if program == "sudo" && args.first().map(String::as_str) == Some("kill") {
                if *self.fail_sudo_kill.borrow() {
                    return Ok(CmdOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "sudo: a password is required".to_string(),
                    });
                }
                let sig = args.get(1).map(String::as_str).unwrap_or("");
                let pid: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                if sig == "-KILL" || (sig == "-TERM" && !*self.ignore_sigterm.borrow()) {
                    self.running_pids.borrow_mut().remove(&pid);
                }
                return Ok(CmdOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if program == "sudo" && args.first().map(String::as_str) == Some("rm") {
                if let Some(path) = args.last() {
                    let _ = fs::remove_file(path);
                }
                return Ok(CmdOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if program == "ip" {
                return Ok(CmdOutput {
                    success: true,
                    stdout: self.ip_output.borrow().clone(),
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

        fn run_interactive(&self, program: &str, args: &[String]) -> std::io::Result<bool> {
            self.interactive_commands
                .borrow_mut()
                .push((program.to_string(), args.to_vec()));
            self.run(program, args).map(|o| o.success)
        }

        fn sleep(&self, _duration: Duration) {}
    }

    fn dummy_profile(dir: &TempDir, name: &str) -> ResolvedProfile {
        let cfg = dir.path().join(format!("{name}.ovpn"));
        fs::write(&cfg, "client\n").unwrap();
        ResolvedProfile {
            name: name.into(),
            config: cfg,
            ca: None,
            auth_user_pass: None,
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: None,
            working_dir: dir.path().to_path_buf(),
            extra_args: vec![],
        }
    }

    #[test]
    fn up_returns_already_running_when_live_pid_exists() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        fs::write(run_dir.path().join("huracan.pid"), "555\n").unwrap();

        let runner = FakeRunner::new(555, "");
        runner.running_pids.borrow_mut().insert(555);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "huracan");

        let outcome = rt.up(&profile, Duration::from_secs(5), &mut || {}).unwrap();
        assert_eq!(outcome, UpOutcome::AlreadyRunning { pid: 555 });
    }

    #[test]
    fn up_launches_openvpn_and_succeeds_with_tun_interface() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let log = "TUN/TAP device tun1 opened\nInitialization Sequence Completed\n";
        let runner = FakeRunner::new(1234, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "serpro");

        let outcome = rt.up(&profile, Duration::from_secs(5), &mut || {}).unwrap();
        assert_eq!(
            outcome,
            UpOutcome::Connected {
                pid: 1234,
                device: Some("tun1".into()),
                interface: Some(InterfaceInfo {
                    name: "tun1".into(),
                    state: "UNKNOWN".into(),
                    addresses: vec!["10.8.0.14/24".into()],
                }),
            }
        );
    }

    #[test]
    fn up_allows_permission_denied_external_file_and_fails_on_missing_user_file() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();

        let missing_profile = ResolvedProfile {
            name: "bad".into(),
            config: cfg_dir.path().join("does-not-exist.ovpn"),
            ca: None,
            auth_user_pass: None,
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: None,
            working_dir: cfg_dir.path().to_path_buf(),
            extra_args: vec![],
        };
        let rt = Runtime::with_poll_interval(
            FakeRunner::new(1, "Initialization Sequence Completed\n"),
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        assert!(matches!(
            rt.up(&missing_profile, Duration::from_secs(5), &mut || {}),
            Err(RuntimeError::MissingFile(_))
        ));

        let locked = cfg_dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        let secret_cfg = locked.join("serpro.conf");
        fs::write(&secret_cfg, "client\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let locked_profile = ResolvedProfile {
            name: "serpro".into(),
            config: secret_cfg,
            ca: None,
            auth_user_pass: None,
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: None,
            working_dir: locked.clone(),
            extra_args: vec![],
        };
        let res = rt.up(&locked_profile, Duration::from_secs(5), &mut || {});
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(res.is_ok());
    }

    #[test]
    fn up_cleans_up_and_returns_log_snippet_on_auth_failed() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let log = "AUTH: Received control message: AUTH_FAILED\n";
        let runner = FakeRunner::new(4321, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "huracan");

        let err = rt
            .up(&profile, Duration::from_secs(5), &mut || {})
            .unwrap_err();
        match err {
            RuntimeError::ConnectionFailed { log_snippet, .. } => {
                assert!(log_snippet.iter().any(|l| l.contains("AUTH_FAILED")));
            }
            other => panic!("expected ConnectionFailed, got {other:?}"),
        }
        assert!(rt.is_running("huracan").is_none());
    }

    #[test]
    fn down_sends_sigterm_and_removes_pid_file() {
        let run_dir = TempDir::new().unwrap();
        let pid_path = run_dir.path().join("serpro.pid");
        fs::write(&pid_path, "888\n").unwrap();

        let runner = FakeRunner::new(888, "");
        runner.running_pids.borrow_mut().insert(888);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let outcome = rt.down("serpro", false).unwrap();
        assert_eq!(
            outcome,
            DownOutcome::Stopped {
                pid: 888,
                forced: false
            }
        );
        assert!(!pid_path.exists());
    }

    #[test]
    fn down_uses_sigkill_only_when_force_is_true() {
        let run_dir = TempDir::new().unwrap();
        let pid_path = run_dir.path().join("serpro.pid");
        fs::write(&pid_path, "777\n").unwrap();

        let runner = FakeRunner::new(777, "");
        runner.running_pids.borrow_mut().insert(777);
        *runner.ignore_sigterm.borrow_mut() = true;
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        assert!(matches!(
            rt.down("serpro", false),
            Err(RuntimeError::TerminateTimeout { pid: 777, .. })
        ));
        assert!(rt.is_running("serpro").is_some());

        let outcome = rt.down("serpro", true).unwrap();
        assert_eq!(
            outcome,
            DownOutcome::Stopped {
                pid: 777,
                forced: true
            }
        );
        assert!(!pid_path.exists());
    }

    #[test]
    fn down_ignores_stale_or_reused_pid() {
        let run_dir = TempDir::new().unwrap();
        fs::write(run_dir.path().join("stale.pid"), "9999\n").unwrap();

        let runner = FakeRunner::new(9999, "");
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        assert_eq!(rt.down("stale", false).unwrap(), DownOutcome::NotRunning);
        assert!(rt.runner.commands.borrow().is_empty());
    }

    #[test]
    fn status_reports_running_with_interface_and_log_tail_or_stopped() {
        let run_dir = TempDir::new().unwrap();
        fs::write(run_dir.path().join("serpro.pid"), "321\n").unwrap();
        fs::write(
            run_dir.path().join("serpro.log"),
            "line 1\nTUN/TAP device tun1 opened\nInitialization Sequence Completed\n",
        )
        .unwrap();

        let runner = FakeRunner::new(321, "");
        runner.running_pids.borrow_mut().insert(321);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        let running = rt.status("serpro", 10);
        assert_eq!(running.pid, Some(321));
        assert_eq!(running.device.as_deref(), Some("tun1"));
        assert_eq!(
            running.interface.as_ref().unwrap().addresses,
            vec!["10.8.0.14/24"]
        );
        assert_eq!(running.recent_logs.len(), 3);

        let stopped = rt.status("huracan", 10);
        assert_eq!(stopped.pid, None);
        assert!(stopped.recent_logs.is_empty());
    }

    #[test]
    fn down_rejects_invalid_profile_name() {
        let run_dir = TempDir::new().unwrap();
        let runner = FakeRunner::new(1, "");
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        assert!(matches!(
            rt.down("../evil", false),
            Err(RuntimeError::InvalidProfileName(_))
        ));
        assert!(rt.runner.commands.borrow().is_empty());
    }

    #[test]
    fn down_propagates_sudo_kill_failure() {
        let run_dir = TempDir::new().unwrap();
        fs::write(run_dir.path().join("serpro.pid"), "500\n").unwrap();
        let runner = FakeRunner::new(500, "");
        runner.running_pids.borrow_mut().insert(500);
        *runner.fail_sudo_kill.borrow_mut() = true;
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );

        assert!(matches!(
            rt.down("serpro", false),
            Err(RuntimeError::CommandFailed { .. })
        ));
    }

    #[test]
    fn up_precreates_readable_log_before_launching_openvpn() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let log = "TUN/TAP device tun1 opened\nInitialization Sequence Completed\n";
        let runner = FakeRunner::new(1234, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "serpro");

        rt.up(&profile, Duration::from_secs(5), &mut || {}).unwrap();
        let cmds = rt.runner.commands.borrow();
        let install_log_pos = cmds.iter().position(|(p, a)| {
            p == "sudo"
                && a.first().map(String::as_str) == Some("install")
                && a.iter().any(|x| x == "644")
        });
        let openvpn_pos = cmds
            .iter()
            .position(|(p, a)| p == "sudo" && a.first().map(String::as_str) == Some("openvpn"));
        assert!(
            install_log_pos.is_some() && openvpn_pos.is_some() && install_log_pos < openvpn_pos,
            "expected log pre-creation before openvpn launch, cmds: {cmds:?}"
        );
    }

    #[test]
    fn up_uses_interactive_runner_for_openvpn_launch() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let log = "DCO device tun1 opened\nInitialization Sequence Completed\n";
        let runner = FakeRunner::new(1234, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "serpro");

        rt.up(&profile, Duration::from_secs(5), &mut || {}).unwrap();
        let interactive = rt.runner.interactive_commands.borrow();
        assert!(
            interactive
                .iter()
                .any(|(p, a)| p == "sudo" && a.first().map(String::as_str) == Some("openvpn")),
            "expected sudo openvpn to run interactively for TTY prompts (sudo/PIN)"
        );
    }

    #[test]
    fn up_with_askpass_pin_creates_0600_file_passes_flag_and_cleans_up() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let log = "DCO device tun1 opened\nInitialization Sequence Completed\n";
        let runner = FakeRunner::new(1234, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "serpro");

        rt.up_with_options(
            &profile,
            Duration::from_secs(5),
            Some("secret-pin"),
            None,
            &mut || {},
        )
        .unwrap();

        let captured_path = rt
            .runner
            .observed_askpass_path
            .borrow()
            .clone()
            .expect("expected --askpass path to be passed to openvpn");
        assert_eq!(
            rt.runner.observed_askpass_content.borrow().as_deref(),
            Some("secret-pin\n")
        );
        assert_eq!(*rt.runner.observed_askpass_mode.borrow(), Some(0o600));
        assert!(
            !captured_path.exists(),
            "temporary askpass file must be deleted after up finishes"
        );
    }

    #[test]
    fn up_cleans_up_openvpn_process_when_interrupted_by_ctrl_c() {
        let run_dir = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        // Connecting log that never finishes
        let log = "DCO device tun1 opened\n";
        let runner = FakeRunner::new(9876, log);
        let rt = Runtime::with_poll_interval(
            runner,
            run_dir.path().to_path_buf(),
            Duration::from_millis(1),
        );
        let profile = dummy_profile(&cfg_dir, "serpro");
        let interrupted = AtomicBool::new(false);

        let err = rt
            .up_with_options(
                &profile,
                Duration::from_secs(5),
                None,
                Some(&interrupted),
                &mut || {
                    interrupted.store(true, Ordering::SeqCst);
                },
            )
            .unwrap_err();

        assert!(matches!(err, RuntimeError::Interrupted { .. }));
        assert!(rt.is_running("serpro").is_none());
        assert!(!run_dir.path().join("serpro.pid").exists());
    }
}
