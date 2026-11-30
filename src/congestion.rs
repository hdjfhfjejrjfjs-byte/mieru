use std::time::{Duration, Instant};

use parking_lot::Mutex;

const INITIAL_RTT: Duration = Duration::from_millis(100);
const MIN_RTO: Duration = Duration::from_millis(20);
const MAX_RTO: Duration = Duration::from_secs(10);

struct RttInner {
    smoothed_rtt: Option<Duration>,
    rtt_var: Duration,
    max_ack_delay: Duration,
    rto_multiplier: f64,
}

/// EWMA RTT / RTO estimator (`pkg/congestion.RTTStats`).
pub struct RttStats {
    inner: Mutex<RttInner>,
}

impl RttStats {
    pub fn new(max_ack_delay: Duration, rto_multiplier: f64) -> Self {
        Self {
            inner: Mutex::new(RttInner {
                smoothed_rtt: None,
                rtt_var: INITIAL_RTT / 2,
                max_ack_delay,
                rto_multiplier,
            }),
        }
    }

    pub fn update_rtt(&self, sample: Duration) {
        if sample.is_zero() {
            return;
        }
        let mut g = self.inner.lock();
        let adjusted = if sample > g.max_ack_delay {
            sample - g.max_ack_delay
        } else {
            sample
        };
        match g.smoothed_rtt {
            None => {
                g.smoothed_rtt = Some(adjusted);
                g.rtt_var = adjusted / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(adjusted);
                g.rtt_var = (g.rtt_var * 3 + diff) / 4;
                g.smoothed_rtt = Some((srtt * 7 + adjusted) / 8);
            }
        }
    }

    pub fn smoothed_rtt(&self) -> Duration {
        self.inner.lock().smoothed_rtt.unwrap_or(Duration::ZERO)
    }

    pub fn rto(&self) -> Duration {
        let g = self.inner.lock();
        let srtt = g.smoothed_rtt.unwrap_or(INITIAL_RTT);
        let base = srtt + (g.rtt_var * 4).max(g.max_ack_delay);
        let scaled = Duration::from_secs_f64(base.as_secs_f64() * g.rto_multiplier);
        scaled.clamp(MIN_RTO, MAX_RTO)
    }
}

struct CubicInner {
    cwnd: f64,
    ssthresh: f64,
    min_window: u32,
    max_window: u32,
    w_max: f64,
    epoch_start: Option<Instant>,
}

/// CUBIC send window controller (`pkg/congestion.CubicSendAlgorithm`).
pub struct CubicSendAlgorithm {
    inner: Mutex<CubicInner>,
}

impl CubicSendAlgorithm {
    pub fn new(min_window: u32, max_window: u32) -> Self {
        Self {
            inner: Mutex::new(CubicInner {
                cwnd: f64::from(min_window.max(32).min(max_window)),
                ssthresh: f64::from(max_window),
                min_window,
                max_window,
                w_max: 0.0,
                epoch_start: None,
            }),
        }
    }

    pub fn congestion_window_size(&self) -> u32 {
        let g = self.inner.lock();
        (g.cwnd as u32).clamp(g.min_window, g.max_window)
    }

    pub fn on_ack(&self) {
        let mut g = self.inner.lock();
        if g.cwnd < g.ssthresh {
            g.cwnd = (g.cwnd + 1.0).min(f64::from(g.max_window));
            return;
        }
        let now = Instant::now();
        let start = *g.epoch_start.get_or_insert(now);
        let t = now.duration_since(start).as_secs_f64();
        let k = if g.w_max > g.cwnd {
            ((g.w_max - g.cwnd) * 0.3 / 0.4).cbrt()
        } else {
            0.0
        };
        let target = 0.4 * (t - k).powi(3) + g.w_max;
        let inc = if target > g.cwnd {
            (target - g.cwnd) / g.cwnd
        } else {
            0.01 / g.cwnd
        };
        g.cwnd = (g.cwnd + inc.max(1.0 / g.cwnd)).min(f64::from(g.max_window));
    }

    pub fn on_loss(&self) {
        let mut g = self.inner.lock();
        g.epoch_start = None;
        g.w_max = g.cwnd;
        g.cwnd = (g.cwnd * 0.7).max(f64::from(g.min_window));
        g.ssthresh = g.cwnd;
    }

    pub fn on_timeout(&self) {
        let mut g = self.inner.lock();
        g.epoch_start = None;
        g.w_max = g.cwnd;
        g.ssthresh = (g.cwnd * 0.7).max(f64::from(g.min_window));
        g.cwnd = f64::from(g.min_window);
    }
}
