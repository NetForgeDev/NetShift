use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::platform::PlatformError;
use super::inspect;

pub struct NetworkMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl NetworkMonitor {
    pub fn start(tx: mpsc::Sender<()>) -> Result<Self, PlatformError> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut prev = inspect::list_adapters_with_luids()
                .map(|l| l.into_iter().map(|a| a.state).collect::<Vec<_>>())
                .unwrap_or_default();
            while !stop_bg.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(3));
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(list) = inspect::list_adapters_with_luids() else {
                    continue;
                };
                let cur: Vec<_> = list.into_iter().map(|a| a.state).collect();
                if cur != prev {
                    prev = cur;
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

impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}