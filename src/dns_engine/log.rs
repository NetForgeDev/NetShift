use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_RING_ENTRIES: usize = 250;
const MAX_LOG_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsLogEntry {
    pub time: String,
    pub domain: String,
    pub qtype: &'static str,
    pub route: &'static str,
    pub status: &'static str,
    pub elapsed_ms: u32,
    pub answer: String,
}

pub const fn qtype_label(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        15 => "MX",
        16 => "TXT",
        33 => "SRV",
        65 => "HTTPS",
        12 => "PTR",
        6 => "SOA",
        2 => "NS",
        _ => "OTHER",
    }
}

fn utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        % 86_400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[derive(Default)]
pub struct RingLog {
    enabled: AtomicBool,
    entries: Mutex<VecDeque<DnsLogEntry>>,
}

impl RingLog {
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn push(
        &self,
        domain: String,
        qtype: u16,
        route: &'static str,
        status: &'static str,
        elapsed_ms: u32,
        answer: String,
    ) {
        if !self.is_enabled() {
            return;
        }
        let Ok(mut q) = self.entries.lock() else {
            return;
        };
        if q.len() >= MAX_RING_ENTRIES {
            q.pop_front();
        }
        q.push_back(DnsLogEntry {
            time: utc_hms(),
            domain,
            qtype: qtype_label(qtype),
            route,
            status,
            elapsed_ms,
            answer,
        });
    }

    pub fn snapshot(&self) -> Vec<DnsLogEntry> {
        self.entries
            .lock()
            .map_or_else(|_| Vec::new(), |q| q.iter().rev().cloned().collect())
    }

    pub fn clear(&self) {
        if let Ok(mut q) = self.entries.lock() {
            q.clear();
        }
    }
}

pub fn service_log_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("service.log")
}

struct FileLoggerState {
    path: PathBuf,
    recent: HashMap<String, (Instant, u32)>,
}

#[derive(Clone)]
pub struct ServiceFileLogger {
    inner: Arc<Mutex<FileLoggerState>>,
}

impl ServiceFileLogger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FileLoggerState {
                path,
                recent: HashMap::new(),
            })),
        }
    }

    pub fn log_error(&self, category: &str, msg: &str) {
        let Ok(mut st) = self.inner.lock() else {
            return;
        };
        let key = format!("{category}:{msg}");
        let now = Instant::now();
        if let Some((last, suppressed)) = st.recent.get_mut(&key)
            && now.duration_since(*last) < Duration::from_secs(30)
        {
            *suppressed += 1;
            return;
        }
        let prev_sup = st.recent.insert(key, (now, 0)).map_or(0, |(_, c)| c);
        if st.recent.len() > 128 {
            st.recent.clear();
        }

        if let Some(parent) = st.path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if fs::metadata(&st.path).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
            let _ = fs::rename(&st.path, st.path.with_extension("log.old"));
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&st.path) {
            let extra = if prev_sup > 0 {
                format!(" (+{prev_sup} repeated)")
            } else {
                String::new()
            };
            let _ = writeln!(f, "[{}] [{category}] {msg}{extra}", utc_hms());
        }
    }
}