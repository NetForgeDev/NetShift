use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ServerOptions;

pub const PIPE_NAME: &str = r"\\.\pipe\NetShift.Engine.v2";
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EngineStatusDto {
    pub host_mode: String,
    pub running: bool,
    pub bound_ip: String,
    pub lan_ips: Vec<String>,
    pub active_profile: Option<String>,
    pub active_adapter: Option<String>,
    pub queries: u64,
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub blocked_hits: u64,
    pub log_enabled: bool,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLogDto {
    pub time: String,
    pub domain: String,
    pub qtype: String,
    pub route: String,
    pub status: String,
    pub elapsed_ms: u32,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupResultDto {
    pub domain: String,
    pub qtype: String,
    pub route: String,
    pub status: String,
    pub elapsed_ms: u32,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    GetLogs,
    SetLogEnabled { enabled: bool },
    ClearLogs,
    ReloadConfig,
    ApplyProfile { name: String },
    ResetAdapter { adapter: String, reset_ip: bool, reset_dns: bool },
    Lookup { domain: String, qtype: u16 },
    FlushDns,
    ResetStats,
    HandoffStop,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "res", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong,
    Status(EngineStatusDto),
    Logs { entries: Vec<DnsLogDto> },
    LookupResult(LookupResultDto),
    Ok { message: String },
    Error { message: String },
}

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

        let connect_res = tokio::select! {
            r = server.connect() => Some(r),
            _ = async {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(750)).await;
                }
            } => None,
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