use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ServerOptions;

pub use crate::platform::ipc_proto::{
    DnsLogDto, EngineStatusDto, IpcRequest, IpcResponse, LookupResultDto,
};

pub const PIPE_NAME: &str = r"\\.\pipe\NetShift.Engine.v2";
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

pub fn send_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let mut pipe = None;
    for attempt in 0..4 {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(f) => {
                pipe = Some(f);
                break;
            }
            Err(_) if attempt < 3 => std::thread::sleep(Duration::from_millis(35)),
            Err(e) => return Err(format!("Engine IPC unavailable: {e}")),
        }
    }
    let mut file = pipe.ok_or_else(|| "Engine IPC unavailable".to_string())?;
    let len = u32::try_from(payload.len()).map_err(|_| "IPC payload too large")?;
    file.write_all(&len.to_le_bytes())
        .and_then(|()| file.write_all(&payload))
        .and_then(|()| file.flush())
        .map_err(|e| format!("IPC write failed: {e}"))?;

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)
        .map_err(|e| format!("IPC read header failed: {e}"))?;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_FRAME_BYTES {
        return Err("Invalid IPC response frame size".into());
    }
    let mut resp_buf = vec![0u8; resp_len];
    file.read_exact(&mut resp_buf)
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
    let mut first = true;
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        opts.reject_remote_clients(true);
        first = false;
        let server = match opts.create(PIPE_NAME) {
            Ok(s) => s,
            Err(e) => {
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                return Err(format!("Failed to create IPC named pipe: {e}"));
            }
        };

        let notified = stop_notify.notified();
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let connect_res = tokio::select! {
            r = server.connect() => Some(r),
            _ = notified => None,
        };
        let Some(Ok(())) = connect_res else {
            continue;
        };

        let h = handler.clone();
        tokio::spawn(async move {
            let mut pipe = server;
            let mut len_buf = [0u8; 4];
            if tokio::time::timeout(Duration::from_secs(3), pipe.read_exact(&mut len_buf))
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
            if tokio::time::timeout(Duration::from_secs(3), pipe.read_exact(&mut body))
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
                let _ = pipe.write_all(&rlen.to_le_bytes()).await;
                let _ = pipe.write_all(&bytes).await;
                let _ = pipe.flush().await;
            }
        });
    }
    Ok(())
}
