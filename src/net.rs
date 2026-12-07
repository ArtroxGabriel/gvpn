#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub state: String,
    pub addresses: Vec<String>,
}

pub fn parse_ip_brief(output: &str) -> Option<InterfaceInfo> {
    let line = output.lines().find(|l| !l.trim().is_empty())?;
    let mut parts = line.split_ascii_whitespace();
    let name = parts.next()?.to_string();
    let state = parts.next()?.to_string();
    let addresses = parts.map(str::to_string).collect();
    Some(InterfaceInfo {
        name,
        state,
        addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tun_line_with_ipv4_and_ipv6() {
        let line = "tun1             UNKNOWN        10.8.0.14/24 fe80::1234/64 \n";
        let info = parse_ip_brief(line).expect("should parse");
        assert_eq!(info.name, "tun1");
        assert_eq!(info.state, "UNKNOWN");
        assert_eq!(info.addresses, vec!["10.8.0.14/24", "fe80::1234/64"]);
    }

    #[test]
    fn parses_up_interface_without_addresses() {
        let info = parse_ip_brief("tun0 UP\n").expect("should parse");
        assert_eq!(info.name, "tun0");
        assert_eq!(info.state, "UP");
        assert!(info.addresses.is_empty());
    }

    #[test]
    fn returns_none_on_empty_output() {
        assert!(parse_ip_brief("   \n").is_none());
    }
}
