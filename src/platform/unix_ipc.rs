use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

pub use crate::platform::ipc_proto::{
    DnsLogDto, EngineStatusDto, IpcRequest, IpcResponse, LookupResultDto,
};

pub const SOCKET_PATH: &str = "/tmp/netshift-engine.sock";
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

pub fn send_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let mut stream = None;
    for attempt in 0..4 {
        match UnixStream::connect(SOCKET_PATH) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                stream = Some(s);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(format!(
                    "Engine IPC permission denied (run NetShift as root): {e}"
                ));
            }
            Err(_) if attempt < 3 => std::thread::sleep(Duration::from_millis(35)),
            Err(e) => return Err(format!("Engine IPC unavailable: {e}")),
        }
    }
    let mut sock = stream.ok_or_else(|| "Engine IPC unavailable".to_string())?;
    let len = u32::try_from(payload.len()).map_err(|_| "IPC payload too large")?;
    sock.write_all(&len.to_le_bytes())
        .and_then(|()| sock.write_all(&payload))
        .and_then(|()| sock.flush())
        .map_err(|e| format!("IPC write failed: {e}"))?;

    let mut len_buf = [0u8; 4];
    sock.read_exact(&mut len_buf)
        .map_err(|e| format!("IPC read header failed: {e}"))?;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_FRAME_BYTES {
        return Err("Invalid IPC response frame size".into());
    }
    let mut resp_buf = vec![0u8; resp_len];
    sock.read_exact(&mut resp_buf)
        .map_err(|e| format!("IPC read body failed: {e}"))?;
    serde_json::from_slice(&resp_buf).map_err(|e| format!("IPC JSON decode failed: {e}"))
}

pub fn is_daemon_alive() -> bool {
    matches!(send_request(&IpcRequest::Ping), Ok(IpcResponse::Pong))
}

pub async fn run_ipc_server<F, Fut>(
    handler: Arc<F>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    stop_notify: Arc<tokio::sync::Notify>,
) -> Result<(), String>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = IpcResponse> + Send + 'static,
{
    let sock_path = Path::new(SOCKET_PATH);
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if !meta.file_type().is_socket() {
            return Err(format!(
                "Refusing to overwrite non-socket file at {SOCKET_PATH}"
            ));
        }
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("Failed to bind IPC socket {SOCKET_PATH}: {e}"))?;
    // Restrict socket to daemon owner so unprivileged local users cannot issue privileged commands
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600));

    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let notified = stop_notify.notified();
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let accept_res = tokio::select! {
            r = listener.accept() => Some(r),
            _ = notified => None,
        };
        let Some(Ok((mut stream, _))) = accept_res else {
            continue;
        };

        let h = handler.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 4];
            if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
                .await
                .is_err()
            {
                return;
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len == 0 || len > MAX_FRAME_BYTES {
                return;
            }
            let mut body = vec![0u8; len];
            if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
                .await
                .is_err()
            {
                return;
            }
            let resp = match serde_json::from_slice::<IpcRequest>(&body) {
                Ok(req) => h(req).await,
                Err(e) => IpcResponse::Error {
                    message: format!("Malformed IPC request: {e}"),
                },
            };
            if let Ok(bytes) = serde_json::to_vec(&resp)
                && let Ok(rlen) = u32::try_from(bytes.len())
            {
                let _ = stream.write_all(&rlen.to_le_bytes()).await;
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
            }
        });
    }
    let _ = std::fs::remove_file(sock_path);
    Ok(())
}
