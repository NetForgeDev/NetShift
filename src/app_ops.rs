use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use iced::Task;
use iced::futures::Stream;
use tokio::sync::mpsc;

use crate::diagnostics::dns_bench::{benchmark_profiles, target_for_profile};
use crate::domain::matcher::{AdapterKind, classify_adapter};
use crate::domain::profile::NetworkProfile;
use crate::platform::NetworkBackend;
use crate::platform::windows::{WindowsBackend, extras, monitor::NetworkMonitor};
use crate::ui::messages::{ActionFeedback, Message, NetworkSnapshotData};
use crate::updater::{check_latest_release, download_and_apply_update};

pub struct ChannelStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ChannelStream<T> {
    type Item = T;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

pub fn monitor_stream() -> impl Stream<Item = Message> {
    let (tx, rx) = mpsc::channel(8);
    std::thread::spawn(move || {
        let (std_tx, std_rx) = std::sync::mpsc::channel();
        let Ok(_mon) = NetworkMonitor::start(std_tx) else { return; };
        while std_rx.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(450));
            while std_rx.try_recv().is_ok() {}
            if tx.blocking_send(Message::NetworkEventTick).is_err() {
                break;
            }
        }
    });
    ChannelStream(rx)
}


pub fn load_network_snapshot() -> Result<NetworkSnapshotData, String> {
    let b = WindowsBackend;
    let default_adapter = b.default_active_adapter().map_err(|e| e.to_string())?;
    let adapters = b.list_adapters().map_err(|e| e.to_string())?;
    let default_metric_adapter = adapters.iter()
        .find(|a| !a.automatic_metric && a.metric == Some(1) && !matches!(classify_adapter(&a.name), AdapterKind::Vpn | AdapterKind::Virtual))
        .map(|a| a.name.clone());
    let current_ssid = extras::current_wifi_ssid();
    Ok(NetworkSnapshotData { elevated: b.is_elevated(), default_adapter, adapters, default_metric_adapter, current_ssid })
}

pub fn spawn_bg<F, M>(work: F, map: M) -> Task<Message>
where
    F: FnOnce() -> Result<ActionFeedback, String> + Send + 'static,
    M: Fn(Result<ActionFeedback, String>) -> Message + Send + 'static,
{
    Task::perform(async move { tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| Err(e.to_string())) }, map)
}

pub fn run_profiles_bench_task(profiles: &[NetworkProfile]) -> Task<Message> {
    let targets: Vec<_> = profiles.iter().filter_map(target_for_profile).collect();
    Task::perform(benchmark_profiles(targets), Message::BenchmarkFinished)
}

pub fn toast_timeout_task(id: u64) -> Task<Message> {
    Task::perform(async move { tokio::time::sleep(Duration::from_secs(3)).await; id }, Message::ToastExpired)
}


pub fn check_update_task() -> Task<Message> {
    Task::perform(
        async { tokio::task::spawn_blocking(check_latest_release).await.unwrap_or_else(|e| Err(e.to_string())) },
        Message::UpdateCheckFinished,
    )
}

pub fn install_update_task(url: String) -> Task<Message> {
    Task::perform(
        async move { tokio::task::spawn_blocking(move || download_and_apply_update(&url)).await.unwrap_or_else(|e| Err(e.to_string())) },
        Message::UpdateInstalled,
    )
}