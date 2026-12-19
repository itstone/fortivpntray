use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(tag = "cmd")]
pub enum Request {
    #[serde(rename = "ping")]
    Ping,

    #[serde(rename = "spawn-vpn")]
    SpawnVpn {
        args: Vec<String>,
        /// VPN password supplied via stdin rather than command-line arguments.
        #[serde(default)]
        password: Option<String>,
        log_path: String,
        /// IP of the VPN server, used to clear a stale /32 host route left by a
        /// previous session before spawning (pre-connect orphan sweep).
        #[serde(default)]
        vpn_server: Option<String>,
    },

    #[serde(rename = "kill-vpn")]
    KillVpn {
        pid: u32,
        gateway: Option<String>,
        /// IP of the VPN server, used to remove its /32 host route on cleanup.
        #[serde(default)]
        vpn_server: Option<String>,
    },

    #[serde(rename = "cleanup-network")]
    CleanupNetwork {
        #[serde(default)]
        gateway: Option<String>,
        #[serde(default)]
        vpn_server: Option<String>,
    },

    #[serde(rename = "setup-dns")]
    SetupDns {
        servers: Vec<String>,
        #[serde(default)]
        suffixes: Vec<String>,
    },

    #[serde(rename = "teardown-dns")]
    TeardownDns,
}

impl Request {
    /// Returns a log-safe summary that never exposes passwords or sensitive values.
    pub fn redacted_summary(&self) -> String {
        match self {
            Request::Ping => "ping".to_string(),
            Request::SpawnVpn {
                args,
                password,
                log_path,
                vpn_server,
            } => format!(
                "spawn-vpn(args_count={}, has_password={}, log_path={}, vpn_server={:?})",
                args.len(),
                password.is_some(),
                log_path,
                vpn_server
            ),
            Request::KillVpn {
                pid,
                gateway,
                vpn_server,
            } => format!(
                "kill-vpn(pid={}, gateway={:?}, vpn_server={:?})",
                pid, gateway, vpn_server
            ),
            Request::CleanupNetwork {
                gateway,
                vpn_server,
            } => format!(
                "cleanup-network(gateway={:?}, vpn_server={:?})",
                gateway, vpn_server
            ),
            Request::SetupDns { servers, suffixes } => format!(
                "setup-dns(servers={:?}, suffixes={:?})",
                servers, suffixes
            ),
            Request::TeardownDns => "teardown-dns".to_string(),
        }
    }

    pub fn is_mutating(&self) -> bool {
        !matches!(self, Request::Ping)
    }
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl Response {
    pub fn success() -> Self {
        Self {
            ok: true,
            error: None,
            pid: None,
            version: None,
        }
    }

    pub fn with_pid(pid: u32) -> Self {
        Self {
            ok: true,
            error: None,
            pid: Some(pid),
            version: None,
        }
    }

    pub fn with_version(version: String) -> Self {
        Self {
            ok: true,
            error: None,
            pid: None,
            version: Some(version),
        }
    }

    pub fn error(msg: String) -> Self {
        Self {
            ok: false,
            error: Some(msg),
            pid: None,
            version: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spawn_request_redacts_password() {
        let json = r#"{"cmd":"spawn-vpn","args":["vpn.example.com:8443","-u","alice"],"password":"super-secret-value","log_path":"/tmp/fortivpntray-1.log"}"#;
        let req: Request = serde_json::from_str(json).expect("should parse spawn-vpn");
        let summary = req.redacted_summary();
        assert!(!summary.contains("super-secret-value"));
        assert!(summary.contains("has_password=true"));
    }

    #[test]
    fn test_cleanup_network_deserializes() {
        let json = r#"{"cmd":"cleanup-network","gateway":"192.168.1.1","vpn_server":"203.0.113.10"}"#;
        let req: Request = serde_json::from_str(json).expect("should parse cleanup-network");
        assert!(req.is_mutating());
        assert!(req.redacted_summary().contains("192.168.1.1"));
    }
}
