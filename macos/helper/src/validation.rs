/// Validate that a string is a valid IPv4 address.
pub fn is_valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u8>().is_ok())
}

/// Validate that a string is a plausible hostname (letters, digits, dots, hyphens).
pub fn is_valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !s.starts_with('-')
        && !s.starts_with('.')
}

/// Validate that a string is a 64-character hexadecimal SHA256 digest.
pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a log file path — must be a direct child file under /tmp/ named fortivpntray-*.log.
pub fn is_valid_log_path(s: &str) -> bool {
    let Some(filename) = s.strip_prefix("/tmp/") else {
        return false;
    };
    filename.starts_with("fortivpntray-")
        && filename.ends_with(".log")
        && filename.len() <= 128
        && !filename.contains("..")
        && !filename.contains('/')
        && filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Check that a process with the given PID is actually a non-zombie openfortivpn process.
pub fn is_openfortivpn_pid(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let output = std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "state=,comm="])
        .output();
    match output {
        Ok(o) if o.status.success() => {
            let line = String::from_utf8_lossy(&o.stdout);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('Z') {
                return false;
            }
            trimmed.contains("openfortivpn")
        }
        _ => false,
    }
}

/// Check whether a process with the given PID currently exists.
pub fn pid_exists(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Validate that a gateway is a valid IPv4 address.
pub fn is_valid_gateway(s: &str) -> bool {
    is_valid_ipv4(s)
}

/// Validate a VPN password supplied over stdin.
pub fn validate_password(password: &str) -> Result<(), String> {
    if password.is_empty() {
        return Err("Password must not be empty".to_string());
    }
    if password.contains('\0') || password.contains('\n') || password.contains('\r') {
        return Err("Password contains invalid control characters".to_string());
    }
    Ok(())
}

fn is_valid_host_port(s: &str) -> bool {
    let mut parts = s.split(':');
    let (Some(host), Some(port_str), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_host = is_valid_ipv4(host) || is_valid_hostname(host);
    let valid_port = port_str.parse::<u16>().map(|p| p >= 1).unwrap_or(false);
    valid_host && valid_port
}

fn is_valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_valid_cipher_list(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, ':' | '!' | '@' | '+' | '-' | '_' | '.')
        })
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
}

/// Strictly allowlist openfortivpn CLI arguments so the privileged helper cannot be
/// abused for arbitrary code execution (e.g., via --pinentry, -c/--config, --pppd-plugin,
/// --pppd-log, --pppd-call, or credential overrides).
pub fn validate_vpn_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Missing gateway host:port argument".to_string());
    }
    if !is_valid_host_port(&args[0]) {
        return Err(format!("Invalid gateway argument: {}", args[0]));
    }

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg.is_empty() || has_control_chars(arg) {
            return Err("Invalid empty or control-character argument".to_string());
        }

        if arg == "-u" {
            i += 1;
            let Some(user) = args.get(i) else {
                return Err("Missing username after -u".to_string());
            };
            if user.is_empty() || has_control_chars(user) {
                return Err("Invalid username value".to_string());
            }
            i += 1;
            continue;
        }

        let allowed = match arg.as_str() {
            "--saml-login"
            | "--set-dns=0"
            | "--no-dns"
            | "--pppd-use-peerdns=0"
            | "--pppd-no-peerdns"
            | "-v"
            | "-vv"
            | "-vvv"
            | "-q"
            | "--set-routes=0"
            | "--set-routes=1"
            | "--no-routes"
            | "--half-internet-routes=0"
            | "--half-internet-routes=1"
            | "--seclevel-1"
            | "--insecure-ssl"
            | "--no-ftm-push"
            | "--use-syslog"
            | "--pppd-use-syslog=0"
            | "--pppd-use-syslog=1"
            | "--pppd-accept-remote=0"
            | "--pppd-accept-remote=1" => true,
            _ => {
                if let Some(val) = arg.strip_prefix("--trusted-cert=") {
                    is_valid_sha256(val)
                } else if let Some(val) = arg.strip_prefix("--realm=") {
                    !val.is_empty() && !val.chars().any(char::is_whitespace)
                } else if let Some(val) = arg.strip_prefix("--saml-login=") {
                    val.parse::<u16>().map(|p| p >= 1).unwrap_or(false)
                } else if let Some(val) = arg.strip_prefix("--persistent=") {
                    val.parse::<u32>().is_ok()
                } else if let Some(val) = arg.strip_prefix("--ifname=") {
                    is_valid_ifname(val)
                } else if let Some(val) = arg.strip_prefix("--sni=") {
                    is_valid_hostname(val)
                } else if let Some(val) = arg.strip_prefix("--min-tls=") {
                    matches!(val, "1.0" | "1.1" | "1.2" | "1.3")
                } else if let Some(val) = arg.strip_prefix("--cipher-list=") {
                    is_valid_cipher_list(val)
                } else if let Some(val) = arg.strip_prefix("--otp=") {
                    !val.is_empty() && !val.chars().any(char::is_whitespace)
                } else if let Some(val) = arg.strip_prefix("--otp-delay=") {
                    val.parse::<u32>().is_ok()
                } else if let Some(val) = arg.strip_prefix("--otp-prompt=") {
                    !val.is_empty()
                } else {
                    false
                }
            }
        };

        if !allowed {
            return Err(format!("Blocked argument: {}", arg));
        }
        i += 1;
    }

    Ok(())
}

/// The only binary we allow the helper to execute.
pub const OPENFORTIVPN_PATH: &str = "/opt/homebrew/bin/openfortivpn";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_ipv4() {
        assert!(is_valid_ipv4("10.0.0.1"));
        assert!(is_valid_ipv4("192.168.1.1"));
        assert!(is_valid_ipv4("0.0.0.0"));
        assert!(is_valid_ipv4("255.255.255.255"));
    }

    #[test]
    fn test_invalid_ipv4() {
        assert!(!is_valid_ipv4("256.0.0.1"));
        assert!(!is_valid_ipv4("10.0.0"));
        assert!(!is_valid_ipv4("10.0.0.1.2"));
        assert!(!is_valid_ipv4("abc.def.ghi.jkl"));
        assert!(!is_valid_ipv4(""));
        assert!(!is_valid_ipv4("+10.0.0.1"));
    }

    #[test]
    fn test_valid_hostname() {
        assert!(is_valid_hostname("corp.example.com"));
        assert!(is_valid_hostname("my-domain.co"));
        assert!(is_valid_hostname("a"));
    }

    #[test]
    fn test_invalid_hostname() {
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("-start.com"));
        assert!(!is_valid_hostname(".start.com"));
        assert!(!is_valid_hostname("bad domain.com"));
        assert!(!is_valid_hostname("bad;domain.com"));
    }

    #[test]
    fn test_valid_log_path() {
        assert!(is_valid_log_path("/tmp/fortivpntray-abc123.log"));
        assert!(is_valid_log_path(
            "/tmp/fortivpntray-550e8400-e29b-41d4-a716-446655440000.log"
        ));
    }

    #[test]
    fn test_invalid_log_path() {
        assert!(!is_valid_log_path("/etc/passwd"));
        assert!(!is_valid_log_path("/tmp/other-file.log"));
        assert!(!is_valid_log_path("/tmp/openvpngui-abc123.log"));
        assert!(!is_valid_log_path("/tmp/fortivpntray-../../etc/passwd"));
        assert!(!is_valid_log_path("/tmp/fortivpntray-sub/nested.log"));
        assert!(!is_valid_log_path("/tmp/fortivpntray-noext"));
    }

    #[test]
    fn test_validate_vpn_args_allows_safe_set() {
        let digest = "a".repeat(64);
        assert!(validate_vpn_args(&[
            "vpn.example.com:8443".to_string(),
            "-u".to_string(),
            "alice".to_string(),
            format!("--trusted-cert={}", digest),
            "--realm=staff".to_string(),
            "--set-dns=0".to_string(),
            "--pppd-use-peerdns=0".to_string(),
            "-v".to_string(),
            "--persistent=5".to_string(),
            "--half-internet-routes=1".to_string(),
            "--sni=gateway.example.com".to_string(),
            "--min-tls=1.2".to_string(),
        ])
        .is_ok());
    }

    #[test]
    fn test_validate_vpn_args_rejects_dangerous_and_unknown() {
        let dangerous = [
            vec!["vpn.example.com:8443", "--pppd-plugin=/evil.so"],
            vec!["vpn.example.com:8443", "--plugin=/evil.so"],
            vec!["vpn.example.com:8443", "--pinentry=/tmp/evil.sh"],
            vec!["vpn.example.com:8443", "-c", "/tmp/evil.conf"],
            vec!["vpn.example.com:8443", "--config=/tmp/evil.conf"],
            vec!["vpn.example.com:8443", "-p", "secret"],
            vec!["vpn.example.com:8443", "--password=secret"],
            vec!["vpn.example.com:8443", "--pppd-log=/etc/evil"],
            vec!["vpn.example.com:8443", "--pppd-ipparam=foo"],
            vec!["vpn.example.com:8443", "--pppd-call=evil"],
            vec!["vpn.example.com:8443", "--set-dns=1"],
            vec!["vpn.example.com:8443", "--ca-file=/tmp/ca.pem"],
            vec!["--saml-login"],
        ];
        for case in dangerous {
            let owned: Vec<String> = case.into_iter().map(String::from).collect();
            assert!(
                validate_vpn_args(&owned).is_err(),
                "Expected rejection for {:?}",
                owned
            );
        }
    }

    #[test]
    fn test_validate_password() {
        assert!(validate_password("p@ss word #1 'quotes'").is_ok());
        assert!(validate_password("").is_err());
        assert!(validate_password("line1\nline2").is_err());
        assert!(validate_password("bad\0byte").is_err());
    }
}
