use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

struct ReplayState {
    entries: HashSet<([u8; 16], String)>,
    order: VecDeque<(Instant, [u8; 16], String)>,
    capacity: usize,
    ttl: Duration,
}

/// Bounded anti-replay tag cache (`pkg/replay` equivalent).
pub struct ReplayCache {
    inner: Mutex<ReplayState>,
}

impl ReplayCache {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(ReplayState {
                entries: HashSet::new(),
                order: VecDeque::new(),
                capacity: capacity.max(64),
                ttl,
            }),
        }
    }

    pub fn is_duplicate(&self, tag: &[u8], source: &str) -> bool {
        if tag.len() < 16 {
            return false;
        }
        let mut key_tag = [0u8; 16];
        key_tag.copy_from_slice(&tag[..16]);
        let now = Instant::now();
        let mut g = self.inner.lock();
        let ttl = g.ttl;
        while let Some((ts, _, _)) = g.order.front() {
            if now.duration_since(*ts) >= ttl {
                if let Some((_, old_tag, old_src)) = g.order.pop_front() {
                    g.entries.remove(&(old_tag, old_src));
                }
            } else {
                break;
            }
        }
        while g.entries.len() >= g.capacity {
            if let Some((_, old_tag, old_src)) = g.order.pop_front() {
                g.entries.remove(&(old_tag, old_src));
            } else {
                break;
            }
        }
        let pair = (key_tag, source.to_string());
        if g.entries.contains(&pair) {
            return true;
        }
        g.entries.insert(pair.clone());
        g.order.push_back((now, pair.0, pair.1));
        false
    }
}
