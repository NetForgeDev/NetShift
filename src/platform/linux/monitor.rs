use std::sync::mpsc;

use super::inspect;
use crate::platform::PlatformError;
use crate::platform::unix_monitor::PollingMonitor;

pub struct NetworkMonitor(#[allow(dead_code)] PollingMonitor);

impl NetworkMonitor {
    pub fn start(tx: mpsc::Sender<()>) -> Result<Self, PlatformError> {
        let mon = PollingMonitor::start(
            || {
                inspect::list_adapters_with_luids()
                    .ok()
                    .map(|l| l.into_iter().map(|a| a.state).collect::<Vec<_>>())
            },
            tx,
        )?;
        Ok(Self(mon))
    }
}
