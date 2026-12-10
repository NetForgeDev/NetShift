use std::time::Duration;

use iced::Task;
use iced::futures::{Stream, StreamExt};
use iced::futures::channel::mpsc;

use crate::diagnostics::dns_bench::{benchmark_profiles_sync, target_for_profile};
use crate::domain::matcher::{AdapterKind, classify_adapter};
use crate::domain::profile::NetworkProfile;
use crate::platform::windows::{extras, inspect, monitor::NetworkMonitor, tray};
use crate::ui::messages::{ActionFeedback, Message, NetworkSnapshotData};
use crate::updater::{check_latest_release, download_and_apply_update};

pub fn monitor_stream() -> impl Stream<Item = Message> {
    let (mut tx, rx) = mpsc::channel(4);
    std::thread::spawn(move || {
        let (std_tx, std_rx) = std::sync::mpsc::channel();
        let Ok(_mon) = NetworkMonitor::start(std_tx) else { return; };
        while std_rx.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(800));
            while std_rx.try_recv().is_ok() {}
            if let Err(e) = tx.try_send(Message::NetworkEventTick) && e.is_disconnected() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1200));
            while std_rx.try_recv().is_ok() {}
        }
    });
    rx
}

pub fn rollback_tick_stream() -> impl Stream<Item = Message> {
    let (mut tx, rx) = mpsc::channel(2);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if let Err(e) = tx.try_send(Message::RollbackTick) && e.is_disconnected() {
                break;
            }
        }
    });
    rx
}

pub fn tray_stream() -> impl Stream<Item = Message> {
    let (tx, rx) = mpsc::channel(8);
    tray::spawn_tray_thread(tx);
    rx.map(Message::TrayEvent)
}

pub fn engine_stats_stream() -> impl Stream<Item = Message> {
    let (mut tx, rx) = mpsc::channel(2);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if let Err(e) = tx.try_send(Message::EngineStatsTick) && e.is_disconnected() {
                break;
            }
        }
    });
    rx
}

pub fn load_network_snapshot() -> Result<NetworkSnapshotData, String> {
    let raw = inspect::list_adapters_with_luids().map_err(|e| e.to_string())?;
    let default_adapter = inspect::default_active_from(&raw);
    let adapters: Vec<_> = raw.into_iter().map(|a| a.state).collect();
    let default_metric_adapter = adapters.iter()
        .find(|a| !a.automatic_metric && a.metric == Some(1) && !matches!(classify_adapter(&a.name), AdapterKind::Vpn | AdapterKind::Virtual))
        .map(|a| a.name.clone());
    let current_ssid = extras::current_wifi_ssid();
    Ok(NetworkSnapshotData { elevated: inspect::is_elevated(), is_win11: extras::supports_native_doh(), default_adapter, adapters, default_metric_adapter, current_ssid })
}

pub fn spawn_bg<F, M>(work: F, map: M) -> Task<Message>
where
    F: FnOnce() -> Result<ActionFeedback, String> + Send + 'static,
    M: Fn(Result<ActionFeedback, String>) -> Message + Send + 'static,
{
    Task::perform(async move { work() }, map)
}

pub fn run_profiles_bench_task(profiles: &[NetworkProfile]) -> Task<Message> {
    let targets: Vec<_> = profiles.iter().filter_map(target_for_profile).collect();
    Task::perform(async move { benchmark_profiles_sync(targets) }, Message::BenchmarkFinished)
}

pub fn toast_timeout_task(id: u64) -> Task<Message> {
    Task::perform(async move { std::thread::sleep(Duration::from_secs(3)); id }, Message::ToastExpired)
}

pub fn check_update_task() -> Task<Message> {
    Task::perform(async { check_latest_release() }, Message::UpdateCheckFinished)
}

pub fn install_update_task(url: String) -> Task<Message> {
    Task::perform(async move { download_and_apply_update(&url) }, Message::UpdateInstalled)
}