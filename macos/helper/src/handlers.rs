use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::protocol::{Request, Response};
use crate::validation;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

static ACTIVE_VPN_PID: AtomicU32 = AtomicU32::new(0);

pub fn handle(request: Request, peer_uid: u32) -> Response {
    match request {
        Request::Ping => handle_ping(),
        Request::SpawnVpn {
            args,
            password,
            log_path,
            vpn_server,
        } => handle_spawn_vpn(args, password, log_path, vpn_server, peer_uid),
        Request::KillVpn {
            pid,
            gateway,
            vpn_server,
        } => handle_kill_vpn(pid, gateway, vpn_server),
        Request::CleanupNetwork {
            gateway,
            vpn_server,
        } => handle_cleanup_network(gateway, vpn_server),
        Request::SetupDns { servers, suffixes } => handle_setup_dns(servers, suffixes),
        Request::TeardownDns => handle_teardown_dns(),
    }
}

/// Called during helper daemon shutdown (SIGTERM/SIGINT) to terminate any active VPN.
pub fn shutdown_active_vpn() {
    let pid = ACTIVE_VPN_PID.load(Ordering::SeqCst);
    if pid > 1 && validation::is_openfortivpn_pid(pid) {
        log::info!("Stopping active openfortivpn PID {} during helper shutdown", pid);
        terminate_openfortivpn(pid);
        cleanup_network(None, None);
    }
}

fn handle_ping() -> Response {
    Response::with_version(env!("CARGO_PKG_VERSION").to_string())
}

fn handle_spawn_vpn(
    args: Vec<String>,
    password: Option<String>,
    log_path: String,
    vpn_server: Option<String>,
    peer_uid: u32,
) -> Response {
    if let Err(e) = validation::validate_vpn_args(&args) {
        return Response::error(e);
    }

    if let Some(ref pw) = password {
        if let Err(e) = validation::validate_password(pw) {
            return Response::error(e);
        }
    }

    if !validation::is_valid_log_path(&log_path) {
        return Response::error(format!("Invalid log path: {}", log_path));
    }

    if let Some(ref s) = vpn_server {
        if !validation::is_valid_ipv4(s) {
            return Response::error(format!("Invalid VPN server: {}", s));
        }
    }

    // Terminate any previous helper-managed instance before spawning a new one.
    let existing = ACTIVE_VPN_PID.load(Ordering::SeqCst);
    if existing > 1 && validation::is_openfortivpn_pid(existing) {
        terminate_openfortivpn(existing);
    }

    // Pre-connect orphan sweep: clear any zombie pppd or stale /32 host route left by
    // a crashed or sleep-dropped session without touching the active default route.
    cleanup_network(None, vpn_server.as_deref());

    // Open the pre-created user log file without following symlinks and verify ownership.
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).append(true);
    #[cfg(target_os = "macos")]
    open_opts.custom_flags(O_NOFOLLOW);

    let log_file = match open_opts.open(&log_path) {
        Ok(f) => f,
        Err(e) => return Response::error(format!("Failed to open log file: {}", e)),
    };

    match log_file.metadata() {
        Ok(meta) if meta.is_file() && (peer_uid == 0 || meta.uid() == peer_uid) => {}
        Ok(_) => return Response::error("Log file ownership or type check failed".to_string()),
        Err(e) => return Response::error(format!("Failed to inspect log file: {}", e)),
    }

    let log_file_stderr = match log_file.try_clone() {
        Ok(f) => f,
        Err(e) => return Response::error(format!("Failed to clone log file handle: {}", e)),
    };

    let mut command = Command::new(validation::OPENFORTIVPN_PATH);
    // Explicitly ignore any ambient /opt/homebrew/etc/openfortivpn/openfortivpn/config file.
    command
        .args(["-c", "/dev/null"])
        .args(&args)
        .stdout(log_file)
        .stderr(log_file_stderr)
        .stdin(if password.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    match command.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            if let Some(pw) = password {
                if let Some(mut stdin) = child.stdin.take() {
                    if let Err(e) = writeln!(stdin, "{}", pw) {
                        log::error!("Failed to write password to openfortivpn stdin: {}", e);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Response::error("Failed to pass credentials to openfortivpn".to_string());
                    }
                    // Drop stdin immediately so openfortivpn sees EOF after the password line.
                }
            }

            ACTIVE_VPN_PID.store(pid, Ordering::SeqCst);
            log::info!("Spawned openfortivpn with PID {}", pid);

            // Reap the child process upon exit so the daemon never leaks zombie processes.
            std::thread::spawn(move || {
                let status = child.wait();
                let _ = ACTIVE_VPN_PID.compare_exchange(
                    pid,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                log::info!("openfortivpn PID {} exited: {:?}", pid, status);
            });

            Response::with_pid(pid)
        }
        Err(e) => Response::error(format!("Failed to spawn openfortivpn: {}", e)),
    }
}

fn handle_kill_vpn(pid: u32, gateway: Option<String>, vpn_server: Option<String>) -> Response {
    if let Some(ref gw) = gateway {
        if !validation::is_valid_gateway(gw) {
            return Response::error(format!("Invalid gateway: {}", gw));
        }
    }

    if let Some(ref s) = vpn_server {
        if !validation::is_valid_ipv4(s) {
            return Response::error(format!("Invalid VPN server: {}", s));
        }
    }

    if validation::is_openfortivpn_pid(pid) {
        log::info!("Killing openfortivpn PID {}", pid);
        terminate_openfortivpn(pid);
    } else if validation::pid_exists(pid) {
        return Response::error(format!("PID {} is not an openfortivpn process", pid));
    } else {
        log::info!(
            "openfortivpn PID {} already exited; running network cleanup",
            pid
        );
    }

    cleanup_network(gateway.as_deref(), vpn_server.as_deref());

    log::info!("VPN cleanup complete for PID {}", pid);
    Response::success()
}

fn handle_cleanup_network(gateway: Option<String>, vpn_server: Option<String>) -> Response {
    if let Some(ref gw) = gateway {
        if !validation::is_valid_gateway(gw) {
            return Response::error(format!("Invalid gateway: {}", gw));
        }
    }

    if let Some(ref s) = vpn_server {
        if !validation::is_valid_ipv4(s) {
            return Response::error(format!("Invalid VPN server: {}", s));
        }
    }

    log::info!("Running standalone network cleanup");
    cleanup_network(gateway.as_deref(), vpn_server.as_deref());
    Response::success()
}

fn terminate_openfortivpn(pid: u32) {
    let _ = Command::new("/bin/kill")
        .args(["-INT", &pid.to_string()])
        .output();

    if !wait_until(Duration::from_secs(2), || !validation::is_openfortivpn_pid(pid)) {
        let _ = Command::new("/bin/kill")
            .args(["-9", &pid.to_string()])
            .output();
        let _ = wait_until(Duration::from_millis(500), || {
            !validation::is_openfortivpn_pid(pid)
        });
    }
}

fn pppd_running() -> bool {
    Command::new("/usr/bin/pgrep")
        .args(["-x", "pppd"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    condition()
}

/// Inspect `/sbin/route -n get default` output to decide whether restoring a saved gateway
/// is safe. Returns `true` only when the default route is missing or still points to a `ppp*`
/// interface; returns `false` when a healthy non-PPP interface (e.g. a new Wi-Fi network)
/// already holds the default route.
fn should_restore_default_route(route_cmd_ok: bool, route_stdout: &str) -> bool {
    if !route_cmd_ok {
        return true;
    }
    for line in route_stdout.lines() {
        let trimmed = line.trim();
        if let Some(iface) = trimmed.strip_prefix("interface:") {
            return iface.trim().starts_with("ppp");
        }
    }
    true
}

/// Tear down leftover VPN networking state. Shared by disconnect, unexpected exit cleanup,
/// and the pre-connect orphan sweep.
fn cleanup_network(gateway: Option<&str>, vpn_server: Option<&str>) {
    // Only stop pppd and wait when pppd is actually running (avoids 1.5s wasted sleep).
    if pppd_running() {
        let _ = Command::new("/usr/bin/killall").args(["pppd"]).output();
        if !wait_until(Duration::from_secs(1), || !pppd_running()) {
            let _ = Command::new("/usr/bin/killall")
                .args(["-KILL", "pppd"])
                .output();
            let _ = wait_until(Duration::from_millis(500), || !pppd_running());
        }
    }

    // Bring down ppp interfaces.
    for iface in ["ppp0", "ppp1", "ppp2"] {
        let _ = Command::new("/sbin/ifconfig").args([iface, "down"]).output();
    }

    // Remove the stale /32 host route to the VPN server.
    if let Some(server) = vpn_server {
        let _ = Command::new("/sbin/route").args(["delete", server]).output();
    }

    // Restore original default route only if it is missing or still stuck on ppp*.
    if let Some(gw) = gateway {
        let check = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output();
        let needs_restore = match check {
            Ok(out) => should_restore_default_route(
                out.status.success(),
                &String::from_utf8_lossy(&out.stdout),
            ),
            Err(_) => false,
        };
        if needs_restore {
            log::info!("Restoring default route via {}", gw);
            let _ = Command::new("/sbin/route")
                .args(["delete", "default"])
                .output();
            let _ = Command::new("/sbin/route")
                .args(["add", "default", gw])
                .output();
        } else {
            log::info!("Default route already points to a non-PPP interface; leaving intact");
        }
    }

    // Remove VPN DNS config and flush resolver cache.
    let _ = run_scutil(b"remove State:/Network/Service/FortiVPNTray/DNS\nquit\n");
    flush_dns_cache();
}

fn run_scutil(input: &[u8]) -> std::io::Result<std::process::ExitStatus> {
    Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(input)?;
            }
            child.wait()
        })
}

fn flush_dns_cache() {
    let _ = Command::new("/usr/bin/dscacheutil")
        .args(["-flushcache"])
        .output();
    let _ = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .output();
}

fn handle_setup_dns(servers: Vec<String>, suffixes: Vec<String>) -> Response {
    if servers.is_empty() {
        return Response::error("No DNS servers provided".to_string());
    }
    for server in &servers {
        if !validation::is_valid_ipv4(server) {
            return Response::error(format!("Invalid DNS server IP: {}", server));
        }
    }

    for s in &suffixes {
        if !validation::is_valid_hostname(s) {
            return Response::error(format!("Invalid DNS suffix: {}", s));
        }
    }

    let servers_str = servers.join(" ");

    let scutil_input = if suffixes.is_empty() {
        format!(
            "d.init\n\
             d.add ServerAddresses * {servers}\n\
             d.add SupplementalMatchDomains * \"\"\n\
             set State:/Network/Service/FortiVPNTray/DNS\n\
             quit\n",
            servers = servers_str,
        )
    } else {
        let domains = suffixes.join(" ");
        format!(
            "d.init\n\
             d.add ServerAddresses * {servers}\n\
             d.add SupplementalMatchDomains * {domains}\n\
             d.add SearchDomains * {domains}\n\
             set State:/Network/Service/FortiVPNTray/DNS\n\
             quit\n",
            servers = servers_str,
            domains = domains,
        )
    };

    log::info!(
        "Setting up DNS with servers: {} suffixes: {:?}",
        servers_str,
        suffixes
    );

    match run_scutil(scutil_input.as_bytes()) {
        Ok(status) if status.success() => {
            flush_dns_cache();
            log::info!("DNS configured successfully");
            Response::success()
        }
        Ok(status) => Response::error(format!("scutil exited with status: {}", status)),
        Err(e) => Response::error(format!("Failed to run scutil: {}", e)),
    }
}

fn handle_teardown_dns() -> Response {
    log::info!("Tearing down DNS configuration");

    match run_scutil(b"remove State:/Network/Service/FortiVPNTray/DNS\nquit\n") {
        Ok(_) => {
            flush_dns_cache();
            log::info!("DNS configuration removed");
            Response::success()
        }
        Err(e) => Response::error(format!("Failed to teardown DNS: {}", e)),
    }
}

#[cfg(test)]
mod tests {
    use super::should_restore_default_route;

    #[test]
    fn test_should_restore_default_route_when_missing_or_ppp() {
        assert!(should_restore_default_route(false, ""));
        assert!(should_restore_default_route(
            true,
            "   route to: default\n  interface: ppp0\n"
        ));
    }

    #[test]
    fn test_should_not_clobber_active_non_ppp_default_route() {
        assert!(!should_restore_default_route(
            true,
            "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n"
        ));
    }
}
