use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub fn read_pid_file(path: &Path) -> std::io::Result<Option<u32>> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(raw.trim().parse::<u32>().ok()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn is_openvpn_pid(pid: u32) -> bool {
    is_openvpn_pid_in(Path::new("/proc"), pid)
}

pub fn is_openvpn_pid_in(proc_root: &Path, pid: u32) -> bool {
    let pid_dir = proc_root.join(pid.to_string());
    if let Ok(comm) = fs::read_to_string(pid_dir.join("comm"))
        && comm.trim() == "openvpn"
    {
        return true;
    }

    if let Ok(cmdline) = fs::read(pid_dir.join("cmdline"))
        && let Some(argv0) = cmdline.split(|&b| b == 0).next()
        && let Ok(argv0_str) = std::str::from_utf8(argv0)
        && Path::new(argv0_str)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "openvpn")
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn reads_valid_pid_and_handles_missing_or_corrupt() {
        let dir = TempDir::new().unwrap();
        let pid_file = dir.path().join("huracan.pid");
        assert_eq!(read_pid_file(&pid_file).unwrap(), None);

        fs::write(&pid_file, "12345\n").unwrap();
        assert_eq!(read_pid_file(&pid_file).unwrap(), Some(12345));

        fs::write(&pid_file, "not-a-pid").unwrap();
        assert_eq!(read_pid_file(&pid_file).unwrap(), None);
    }

    #[test]
    fn verifies_openvpn_pid_and_rejects_reused_pid() {
        let proc_root = TempDir::new().unwrap();

        let ovpn_dir = proc_root.path().join("4242");
        fs::create_dir(&ovpn_dir).unwrap();
        fs::write(ovpn_dir.join("comm"), "openvpn\n").unwrap();
        assert!(is_openvpn_pid_in(proc_root.path(), 4242));

        let reused_dir = proc_root.path().join("9999");
        fs::create_dir(&reused_dir).unwrap();
        fs::write(reused_dir.join("comm"), "bash\n").unwrap();
        fs::write(reused_dir.join("cmdline"), b"/bin/bash\0-i\0").unwrap();
        assert!(!is_openvpn_pid_in(proc_root.path(), 9999));

        assert!(!is_openvpn_pid_in(proc_root.path(), 7777));
    }
}
