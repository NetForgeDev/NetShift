use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub fn wake_and_quit_tray() {}

pub fn notify_tray_sync() {}

pub fn run_tray_ui_loop(stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(300));
    }
}
