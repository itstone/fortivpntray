use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Mutex;

use crate::handlers;
use crate::protocol::{Request, Response};

pub const SOCKET_PATH: &str = "/var/run/fortivpntray-helper.sock";
const MAX_REQUEST_BYTES: u64 = 65_536;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = Path::new(SOCKET_PATH);
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;

    // Allow desktop users to connect to the Unix socket; each connection is authenticated
    // via peer credentials (root or the active macOS console user).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o666))?;
    }

    let command_lock = Arc::new(Mutex::new(()));
    log::info!("Listening on {}", SOCKET_PATH);

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let lock = Arc::clone(&command_lock);
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, lock).await {
                        log::error!("Connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                log::error!("Accept error: {}", e);
            }
        }
    }
}

fn is_authorized_peer(peer_uid: u32) -> bool {
    if peer_uid == 0 {
        return true;
    }
    match fs::metadata("/dev/console") {
        Ok(meta) => {
            let console_uid = meta.uid();
            console_uid != 0 && peer_uid == console_uid
        }
        Err(_) => false,
    }
}

async fn handle_connection(
    stream: tokio::net::UnixStream,
    command_lock: Arc<Mutex<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let peer_uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(e) => {
            log::warn!("Rejected connection without peer credentials: {}", e);
            return Ok(());
        }
    };

    let (reader, mut writer) = stream.into_split();

    if !is_authorized_peer(peer_uid) {
        log::warn!("Rejected unauthorized peer UID {}", peer_uid);
        let response = Response::error("Unauthorized helper client".to_string());
        write_response(&mut writer, &response).await?;
        return Ok(());
    }

    let mut buf_reader = BufReader::new(reader.take(MAX_REQUEST_BYTES));
    let mut line = String::new();

    match tokio::time::timeout(READ_TIMEOUT, buf_reader.read_line(&mut line)).await {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(_)) => {
            if !line.ends_with('\n') && line.len() as u64 >= MAX_REQUEST_BYTES {
                let response = Response::error("Request exceeds maximum allowed size".to_string());
                write_response(&mut writer, &response).await?;
                return Ok(());
            }
        }
        Ok(Err(e)) => return Err(Box::new(e)),
        Err(_) => {
            let response = Response::error("Timed out reading helper request".to_string());
            let _ = write_response(&mut writer, &response).await;
            return Ok(());
        }
    }

    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let response = match serde_json::from_str::<Request>(trimmed) {
        Ok(request) => {
            log::debug!("Received: {}", request.redacted_summary());
            let _guard = if request.is_mutating() {
                Some(command_lock.lock().await)
            } else {
                None
            };
            tokio::task::spawn_blocking(move || handlers::handle(request, peer_uid))
                .await
                .unwrap_or_else(|e| Response::error(format!("Handler panicked: {}", e)))
        }
        Err(e) => Response::error(format!("Invalid request: {}", e)),
    };

    write_response(&mut writer, &response).await?;
    Ok(())
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    response: &Response,
) -> Result<(), Box<dyn std::error::Error>> {
    let response_json = serde_json::to_string(response)?;
    log::debug!("Responding: {}", response_json);
    writer.write_all(response_json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}
