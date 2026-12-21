use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::platform::PlatformError;

/// Shared lightweight polling network monitor used by Linux and macOS backends.
pub struct PollingMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PollingMonitor {
    pub fn start<T, F>(mut snapshot_fn: F, tx: mpsc::Sender<()>) -> Result<Self, PlatformError>
    where
        T: PartialEq + Send + 'static,
        F: FnMut() -> Option<T> + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut prev = snapshot_fn();
            while !stop_bg.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(3));
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Some(cur) = snapshot_fn() else {
                    continue;
                };
                if prev.as_ref() != Some(&cur) {
                    prev = Some(cur);
                    if tx.send(()).is_err() {
                        break;
                    }
                }
            }
        });
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for PollingMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
