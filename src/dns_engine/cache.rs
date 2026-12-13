use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

const MAX_CACHE_ENTRIES: usize = 2048;

#[derive(Clone)]
struct CacheEntry {
    expires_at: Instant,
    last_used: Instant,
    packet: Vec<u8>,
}

#[derive(Default)]
pub struct DnsCache {
    map: Mutex<HashMap<(String, u16, u16), CacheEntry>>,
}

impl DnsCache {
    pub fn get(&self, key: &(String, u16, u16)) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut guard = self.map.lock().ok()?;
        let entry = guard.get_mut(key)?;
        if entry.expires_at <= now {
            guard.remove(key);
            return None;
        }
        entry.last_used = now;
        Some(entry.packet.clone())
    }

    pub fn insert(&self, key: (String, u16, u16), ttl_secs: u64, packet: Vec<u8>) {
        let now = Instant::now();
        let Ok(mut guard) = self.map.lock() else {
            return;
        };
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_CACHE_ENTRIES {
                let mut by_age: Vec<_> = guard
                    .iter()
                    .map(|(k, v)| (v.last_used, k.clone()))
                    .collect();
                by_age.sort_by_key(|(ts, _)| *ts);
                let evict_count = (MAX_CACHE_ENTRIES / 4).max(1);
                for (_, old_key) in by_age.into_iter().take(evict_count) {
                    guard.remove(&old_key);
                }
            }
        }
        guard.insert(
            key,
            CacheEntry {
                expires_at: now + Duration::from_secs(ttl_secs),
                last_used: now,
                packet,
            },
        );
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.clear();
        }
    }
}

type FlightKey = (String, u16, bool);
type FlightSlot = Arc<watch::Sender<Option<Vec<u8>>>>;

#[derive(Default)]
pub struct Singleflight {
    active: Mutex<HashMap<FlightKey, FlightSlot>>,
}

pub enum FlightAcquire {
    Leader(FlightLeader),
    Follower(watch::Receiver<Option<Vec<u8>>>),
}

pub struct FlightLeader {
    owner: Arc<Singleflight>,
    key: FlightKey,
    tx: FlightSlot,
    finished: bool,
}

impl FlightLeader {
    pub fn complete(mut self, resp: Vec<u8>) {
        self.finished = true;
        let _ = self.tx.send(Some(resp));
        if let Ok(mut guard) = self.owner.active.lock() {
            guard.remove(&self.key);
        }
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut guard) = self.owner.active.lock() {
                guard.remove(&self.key);
            }
            let _ = self.tx.send(Some(Vec::new()));
        }
    }
}

impl Singleflight {
    pub fn acquire(self: &Arc<Self>, key: FlightKey) -> FlightAcquire {
        let Ok(mut guard) = self.active.lock() else {
            let (tx, _) = watch::channel(None);
            return FlightAcquire::Leader(FlightLeader {
                owner: self.clone(),
                key,
                tx: Arc::new(tx),
                finished: false,
            });
        };
        if let Some(existing) = guard.get(&key) {
            return FlightAcquire::Follower(existing.subscribe());
        }
        let (tx, _) = watch::channel(None);
        let slot = Arc::new(tx);
        guard.insert(key.clone(), slot.clone());
        FlightAcquire::Leader(FlightLeader {
            owner: self.clone(),
            key,
            tx: slot,
            finished: false,
        })
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.clear();
        }
    }
}