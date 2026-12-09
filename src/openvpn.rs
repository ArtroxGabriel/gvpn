use std::path::Path;

use crate::config::ResolvedProfile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogState {
    Connecting { device: Option<String> },
    Connected { device: Option<String> },
    Failed { reason: String },
}

pub fn build_openvpn_args(
    profile: &ResolvedProfile,
    pid_file: &Path,
    log_file: &Path,
) -> Vec<String> {
    build_openvpn_args_with_askpass(profile, pid_file, log_file, None)
}

pub fn build_openvpn_args_with_askpass(
    profile: &ResolvedProfile,
    pid_file: &Path,
    log_file: &Path,
    askpass_file: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "--cd".to_string(),
        profile.working_dir.to_string_lossy().into_owned(),
        "--config".to_string(),
        profile.config.to_string_lossy().into_owned(),
    ];

    if let Some(ca) = &profile.ca {
        args.push("--ca".to_string());
        args.push(ca.to_string_lossy().into_owned());
    }
    if let Some(auth) = &profile.auth_user_pass {
        args.push("--auth-user-pass".to_string());
        args.push(auth.to_string_lossy().into_owned());
    }
    if let Some(cert) = &profile.cert {
        args.push("--cert".to_string());
        args.push(cert.to_string_lossy().into_owned());
    }
    if let Some(key) = &profile.key {
        args.push("--key".to_string());
        args.push(key.to_string_lossy().into_owned());
    }
    if let Some(tls_crypt) = &profile.tls_crypt {
        args.push("--tls-crypt".to_string());
        args.push(tls_crypt.to_string_lossy().into_owned());
    }
    if let Some(pkcs12) = &profile.pkcs12 {
        args.push("--pkcs12".to_string());
        args.push(pkcs12.to_string_lossy().into_owned());
    }
    if let Some(askpass) = askpass_file {
        args.push("--askpass".to_string());
        args.push(askpass.to_string_lossy().into_owned());
    }

    args.extend(profile.extra_args.iter().cloned());

    args.push("--writepid".to_string());
    args.push(pid_file.to_string_lossy().into_owned());
    args.push("--log".to_string());
    args.push(log_file.to_string_lossy().into_owned());
    args.push("--daemon".to_string());

    args
}

pub fn extract_tun_device(log_contents: &str) -> Option<String> {
    const PREFIXES: &[&str] = &["TUN/TAP device ", "DCO device ", "ovpn-dco device "];
    const SUFFIX: &str = " opened";

    let mut found = None;
    for line in log_contents.lines() {
        for prefix in PREFIXES {
            if let Some(after_prefix) = line.split_once(prefix).map(|(_, rest)| rest)
                && let Some(raw_dev) = after_prefix.split_once(SUFFIX).map(|(dev, _)| dev.trim())
            {
                let dev = raw_dev.trim_start_matches('[').trim_end_matches(']').trim();
                if !dev.is_empty() {
                    found = Some(dev.to_string());
                }
            }
        }
    }
    found
}

pub fn parse_log_state(log_contents: &str) -> LogState {
    let device = extract_tun_device(log_contents);
    for line in log_contents.lines() {
        if line.contains("AUTH_FAILED") {
            return LogState::Failed {
                reason: "authentication failed (AUTH_FAILED)".to_string(),
            };
        }
        if line.contains("private key password verification failed")
            || line.contains("PKCS12_parse failed")
        {
            return LogState::Failed {
                reason: "incorrect PKCS#12 PIN / private key password".to_string(),
            };
        }
        if line.contains("Exiting due to fatal error") {
            return LogState::Failed {
                reason: "OpenVPN exited due to fatal error".to_string(),
            };
        }
    }
    if log_contents
        .lines()
        .any(|line| line.contains("Initialization Sequence Completed"))
    {
        return LogState::Connected { device };
    }
    LogState::Connecting { device }
}

pub fn tail_lines(log_contents: &str, count: usize) -> Vec<&str> {
    if count == 0 {
        return Vec::new();
    }
    let lines: Vec<&str> = log_contents.lines().collect();
    let start = lines.len().saturating_sub(count);
    lines[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResolvedProfile;
    use std::path::{Path, PathBuf};

    #[test]
    fn builds_huracan_and_serpro_openvpn_args() {
        let huracan = ResolvedProfile {
            name: "huracan".into(),
            config: PathBuf::from("/home/u/.config/gvpn/profiles/huracan/huracan.ovpn"),
            ca: Some(PathBuf::from(
                "/home/u/.config/gvpn/profiles/huracan/ca.crt",
            )),
            auth_user_pass: Some(PathBuf::from(
                "/home/u/.config/gvpn/profiles/huracan/pass.txt",
            )),
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: None,
            working_dir: PathBuf::from("/home/u/.config/gvpn/profiles/huracan"),
            extra_args: vec!["--verb".into(), "3".into()],
        };

        let args = build_openvpn_args(
            &huracan,
            Path::new("/run/gvpn/huracan.pid"),
            Path::new("/run/gvpn/huracan.log"),
        );

        assert_eq!(
            args,
            vec![
                "--cd",
                "/home/u/.config/gvpn/profiles/huracan",
                "--config",
                "/home/u/.config/gvpn/profiles/huracan/huracan.ovpn",
                "--ca",
                "/home/u/.config/gvpn/profiles/huracan/ca.crt",
                "--auth-user-pass",
                "/home/u/.config/gvpn/profiles/huracan/pass.txt",
                "--verb",
                "3",
                "--writepid",
                "/run/gvpn/huracan.pid",
                "--log",
                "/run/gvpn/huracan.log",
                "--daemon",
            ]
        );
    }

    #[test]
    fn parses_connected_log_and_extracts_tun_device() {
        let log = "\
Mon Dec 07 08:20:01 2026 OpenVPN 2.6.12 x86_64-pc-linux-gnu
Mon Dec 07 08:20:02 2026 TUN/TAP device tun1 opened
Mon Dec 07 08:20:02 2026 /usr/bin/update-systemd-resolved tun1 1500 0 10.8.0.14 255.255.255.0 init
Mon Dec 07 08:20:03 2026 Initialization Sequence Completed
";
        assert_eq!(
            parse_log_state(log),
            LogState::Connected {
                device: Some("tun1".into())
            }
        );
        assert_eq!(extract_tun_device(log), Some("tun1".into()));
    }

    #[test]
    fn extracts_dco_device_from_openvpn_27_log() {
        let log = "\
2026-12-07 08:57:32 us=368295 DCO device tun1 opened
2026-12-07 08:57:32 us=368308 ovpn-dco device [tun1] opened
2026-12-07 08:57:32 us=511557 Initialization Sequence Completed
";
        assert_eq!(
            parse_log_state(log),
            LogState::Connected {
                device: Some("tun1".into())
            }
        );
        assert_eq!(extract_tun_device(log), Some("tun1".into()));
    }

    #[test]
    fn parses_connecting_log_before_completion() {
        let log = "Mon Dec 07 08:20:02 2026 TUN/TAP device tun0 opened\n";
        assert_eq!(
            parse_log_state(log),
            LogState::Connecting {
                device: Some("tun0".into())
            }
        );
    }

    #[test]
    fn parses_fatal_errors() {
        let auth_log = "Mon Dec 07 08:20:02 2026 AUTH: Received control message: AUTH_FAILED\n";
        assert!(matches!(parse_log_state(auth_log), LogState::Failed { .. }));

        let fatal_log = "Options error: --ca fails with 'missing.ca'\nExiting due to fatal error\n";
        assert!(matches!(
            parse_log_state(fatal_log),
            LogState::Failed { .. }
        ));
    }

    #[test]
    fn tail_lines_returns_last_n_lines() {
        let log: String = (1..=25).map(|i| format!("line {i}\n")).collect();
        let tail = tail_lines(&log, 10);
        assert_eq!(tail.len(), 10);
        assert_eq!(tail[0], "line 16");
        assert_eq!(tail[9], "line 25");

        let short = "a\nb\n";
        assert_eq!(tail_lines(short, 10), vec!["a", "b"]);
    }

    #[test]
    fn builds_pkcs12_openvpn_arg() {
        let serpro = ResolvedProfile {
            name: "serpro".into(),
            config: PathBuf::from("/home/u/.config/gvpn/profiles/serpro/serpro.conf"),
            ca: None,
            auth_user_pass: None,
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: Some(PathBuf::from(
                "/home/u/.config/gvpn/profiles/serpro/client.pfx",
            )),
            working_dir: PathBuf::from("/home/u/.config/gvpn/profiles/serpro"),
            extra_args: vec![],
        };

        let args = build_openvpn_args(
            &serpro,
            Path::new("/run/gvpn/serpro.pid"),
            Path::new("/run/gvpn/serpro.log"),
        );

        assert!(
            args.windows(2).any(|w| w
                == [
                    "--pkcs12",
                    "/home/u/.config/gvpn/profiles/serpro/client.pfx"
                ]),
            "expected --pkcs12 in {args:?}"
        );

        let args_with_askpass = build_openvpn_args_with_askpass(
            &serpro,
            Path::new("/run/gvpn/serpro.pid"),
            Path::new("/run/gvpn/serpro.log"),
            Some(Path::new("/tmp/gvpn-askpass.tmp")),
        );
        assert!(
            args_with_askpass
                .windows(2)
                .any(|w| w == ["--askpass", "/tmp/gvpn-askpass.tmp"]),
            "expected --askpass in {args_with_askpass:?}"
        );
    }

    #[test]
    fn parses_wrong_pkcs12_pin_error() {
        let log = "2026-12-09 14:32:31 Error: private key password verification failed\n";
        match parse_log_state(log) {
            LogState::Failed { reason } => assert!(reason.contains("PIN")),
            other => panic!("expected Failed, got {other:?}"),
        }
    }
}
