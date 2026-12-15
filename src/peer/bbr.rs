//! Delivery-rate BBR-style QUIC congestion controller tuned for `quinn-proto`.
//!
//! `quinn-proto-0.11.19`'s built-in experimental `Bbr` divides individual single-packet
//! ACKs inside a batched ACK frame by the multi-packet inter-ACK time (underestimating
//! link bandwidth by ~10x under `AckFrequencyConfig`), does not feed Quinn's `Pacer`, and
//! stalls periodically in 200ms 4-packet `ProbeRtt` phases. `PeerBbr` instead:
//!
//! - Aggregates all packet acknowledgements within an ACK batch in `on_end_acks`,
//! - Tracks delivery rate across `sent_snapshots` bounded below by `min_rtt`,
//! - Sizes `cwnd = gain * BDP + ack_agg_headroom` so Quinn's `1.25 * window / smoothed_rtt`
//!   pacer naturally paces at the estimated bottleneck rate, and
//! - Absorbs low non-congestion WAN packet loss (<5%/round when RTT is flat) while
//!   backing off cleanly on heavy loss or RTT inflation.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

const DEFAULT_INITIAL_WINDOW: u64 = 256 * 1024;
const MAX_CWND: u64 = 16 * 1024 * 1024;
const BW_WINDOW_ROUNDS: u64 = 10;
const MAX_SENT_SNAPSHOTS: usize = 4096;
const STARTUP_PLATEAU_ROUNDS: u32 = 3;
const STARTUP_GROWTH_RATIO: f64 = 1.25;
const HEAVY_LOSS_RATIO: f64 = 0.05;
const INFLATED_LOSS_RATIO: f64 = 0.02;
const HEAVY_LOSS_MIN_ROUND_BYTES: u64 = 64 * 1024;
const BACKOFF_FACTOR: f64 = 0.85;
const PROBE_BW_GAINS: [f64; 8] = [1.50, 0.85, 1.25, 1.25, 1.25, 1.25, 1.25, 1.25];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw { phase: usize },
}

#[derive(Debug, Clone, Default)]
struct BwWindow {
    samples: VecDeque<(u64, u64)>,
}

impl BwWindow {
    fn update(&mut self, round: u64, bw: u64) {
        while let Some(&(r, _)) = self.samples.front() {
            if r + BW_WINDOW_ROUNDS < round {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(_, tail_bw)) = self.samples.back() {
            if tail_bw <= bw {
                self.samples.pop_back();
            } else {
                break;
            }
        }
        self.samples.push_back((round, bw));
    }

    fn max(&self) -> u64 {
        self.samples.front().map(|&(_, bw)| bw).unwrap_or(0)
    }

    fn cap(&mut self, round: u64, max_bw: u64) {
        self.samples.clear();
        if max_bw > 0 {
            self.samples.push_back((round, max_bw));
        }
    }

    fn clear(&mut self) {
        self.samples.clear();
    }
}

/// Factory configuration for [`PeerBbr`].
#[derive(Debug, Clone)]
pub struct PeerBbrConfig {
    initial_window: u64,
}

impl PeerBbrConfig {
    /// Sets the initial congestion window in bytes (default `256 KiB`).
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for PeerBbrConfig {
    fn default() -> Self {
        Self {
            initial_window: DEFAULT_INITIAL_WINDOW,
        }
    }
}

impl ControllerFactory for PeerBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(PeerBbr::new(self, now, current_mtu))
    }
}

/// Delivery-rate congestion controller for `megarest-peer-v1`.
#[derive(Debug, Clone)]
pub struct PeerBbr {
    config: Arc<PeerBbrConfig>,
    current_mtu: u64,
    cwnd: u64,
    mode: Mode,
    bw_window: BwWindow,
    delivered: u64,
    sent_snapshots: VecDeque<(Instant, u64)>,
    min_rtt: Option<Duration>,
    smoothed_rtt: Option<Duration>,
    round_count: u64,
    round_end_pn: u64,
    round_started_at: Option<Instant>,
    max_sent_pn: u64,
    full_bw: u64,
    rounds_without_gain: u32,
    round_acked_bytes: u64,
    round_lost_bytes: u64,
    round_had_non_app_limited: bool,
    probe_up_floor: u64,
    // Per-ACK-batch accumulator populated across `on_ack` calls and flushed in `on_end_acks`.
    batch_acked_bytes: u64,
    batch_earliest_sent: Option<Instant>,
    batch_latest_sent: Option<Instant>,
    batch_app_limited: bool,
    batch_min_rtt: Duration,
    batch_smoothed_rtt: Option<Duration>,
}

impl PeerBbr {
    /// Constructs a new [`PeerBbr`] instance for a connection.
    pub fn new(config: Arc<PeerBbrConfig>, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let min_cwnd = 4 * mtu;
        Self {
            cwnd: config.initial_window.clamp(min_cwnd, MAX_CWND),
            config,
            current_mtu: mtu,
            mode: Mode::Startup,
            bw_window: BwWindow::default(),
            delivered: 0,
            sent_snapshots: VecDeque::new(),
            min_rtt: None,
            smoothed_rtt: None,
            round_count: 0,
            round_end_pn: 0,
            round_started_at: Some(now),
            max_sent_pn: 0,
            full_bw: 0,
            rounds_without_gain: 0,
            round_acked_bytes: 0,
            round_lost_bytes: 0,
            round_had_non_app_limited: false,
            probe_up_floor: 0,
            batch_acked_bytes: 0,
            batch_earliest_sent: None,
            batch_latest_sent: None,
            batch_app_limited: true,
            batch_min_rtt: Duration::ZERO,
            batch_smoothed_rtt: None,
        }
    }

    fn min_cwnd(&self) -> u64 {
        4 * self.current_mtu
    }

    fn ack_agg_headroom(&self) -> u64 {
        16 * self.current_mtu
    }

    fn bdp_bytes(&self) -> u64 {
        let max_bw = self.bw_window.max();
        let Some(min_rtt) = self.min_rtt else {
            return 0;
        };
        if max_bw == 0 || min_rtt.is_zero() {
            return 0;
        }
        ((u128::from(max_bw) * min_rtt.as_nanos()) / 1_000_000_000) as u64
    }

    fn delivered_at(&self, sent: Instant) -> u64 {
        self.sent_snapshots
            .iter()
            .rev()
            .find(|&&(ts, _)| ts <= sent)
            .map(|&(_, d)| d)
            .unwrap_or(0)
    }

    fn reset_batch(&mut self) {
        self.batch_acked_bytes = 0;
        self.batch_earliest_sent = None;
        self.batch_latest_sent = None;
        self.batch_app_limited = true;
        self.batch_min_rtt = Duration::ZERO;
        self.batch_smoothed_rtt = None;
    }

    fn record_ack_packet(
        &mut self,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt_min: Duration,
        rtt_smoothed: Duration,
    ) {
        if self.batch_acked_bytes == 0 {
            self.batch_earliest_sent = Some(sent);
            self.batch_latest_sent = Some(sent);
            self.batch_app_limited = app_limited;
            self.batch_min_rtt = rtt_min;
        } else {
            if let Some(prev) = self.batch_earliest_sent {
                self.batch_earliest_sent = Some(prev.min(sent));
            }
            if let Some(prev) = self.batch_latest_sent {
                self.batch_latest_sent = Some(prev.max(sent));
            }
            self.batch_app_limited &= app_limited;
            if !rtt_min.is_zero()
                && (self.batch_min_rtt.is_zero() || rtt_min < self.batch_min_rtt)
            {
                self.batch_min_rtt = rtt_min;
            }
        }
        self.batch_smoothed_rtt = Some(rtt_smoothed);
        self.batch_acked_bytes = self.batch_acked_bytes.saturating_add(bytes);
    }
}

impl Controller for PeerBbr {
    fn on_sent(&mut self, now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_pn = last_packet_number;
        if self
            .sent_snapshots
            .back()
            .is_some_and(|&(ts, _)| ts == now)
        {
            return;
        }
        if self.sent_snapshots.len() >= MAX_SENT_SNAPSHOTS {
            self.sent_snapshots.pop_front();
        }
        self.sent_snapshots.push_back((now, self.delivered));
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack_packet(sent, bytes, app_limited, rtt.min(), rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let batch_acked = self.batch_acked_bytes;
        let earliest_sent = self.batch_earliest_sent;
        let latest_sent = self.batch_latest_sent;
        let batch_app_limited = self.batch_app_limited;
        let batch_min_rtt = self.batch_min_rtt;
        let batch_smoothed_rtt = self.batch_smoothed_rtt;
        self.reset_batch();

        if batch_acked == 0 {
            return;
        }

        self.delivered = self.delivered.saturating_add(batch_acked);
        self.round_acked_bytes = self.round_acked_bytes.saturating_add(batch_acked);

        if !batch_min_rtt.is_zero() {
            self.min_rtt = Some(match self.min_rtt {
                Some(prev) => prev.min(batch_min_rtt),
                None => batch_min_rtt,
            });
        }
        if batch_smoothed_rtt.is_some() {
            self.smoothed_rtt = batch_smoothed_rtt;
        }

        let is_app_limited = app_limited || batch_app_limited;
        if !is_app_limited {
            self.round_had_non_app_limited = true;
        }
        if let Some(sample_sent) = latest_sent {
            let delivered_at_send = self.delivered_at(sample_sent);
            let mut interval = now.saturating_duration_since(sample_sent);
            if let Some(min_rtt) = self.min_rtt
                && !min_rtt.is_zero()
            {
                interval = interval.max(min_rtt);
            }
            let delivered_delta = self
                .delivered
                .saturating_sub(delivered_at_send)
                .max(batch_acked);
            if !interval.is_zero() {
                let delivery_rate =
                    ((u128::from(delivered_delta) * 1_000_000_000) / interval.as_nanos()) as u64;
                if delivery_rate > 0
                    && (!is_app_limited || delivery_rate > self.bw_window.max())
                {
                    self.bw_window.update(self.round_count, delivery_rate);
                }
            }
        }

        if let Some(earliest) = earliest_sent
            && let Some(prune_before) = earliest.checked_sub(Duration::from_secs(2))
        {
            while self.sent_snapshots.len() > 1
                && self
                    .sent_snapshots
                    .front()
                    .is_some_and(|&(ts, _)| ts < prune_before)
            {
                self.sent_snapshots.pop_front();
            }
        }

        let time_round_elapsed = self.min_rtt.is_some_and(|mr| {
            !mr.is_zero()
                && self
                    .round_started_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= mr)
        });
        let is_round_start = match largest_packet_num_acked {
            Some(pn) => pn > self.round_end_pn,
            None => time_round_elapsed,
        };

        let mut heavy_congestion = false;
        let mut round_was_active = false;
        let rtt_inflated = match (self.min_rtt, self.smoothed_rtt) {
            (Some(min_r), Some(sm_r)) if !min_r.is_zero() => {
                sm_r.as_secs_f64() > min_r.as_secs_f64() * 1.5
            }
            _ => false,
        };
        let cruise_inflated = match (self.min_rtt, self.smoothed_rtt) {
            (Some(min_r), Some(sm_r)) if !min_r.is_zero() => {
                sm_r.as_secs_f64() > min_r.as_secs_f64() * 1.35
            }
            _ => false,
        };

        if is_round_start {
            round_was_active = self.round_had_non_app_limited;
            self.round_had_non_app_limited = false;
            if round_was_active {
                self.round_count += 1;
            }
            self.round_end_pn = self.max_sent_pn;
            self.round_started_at = Some(now);

            let round_total = self.round_acked_bytes.saturating_add(self.round_lost_bytes);
            if round_total >= HEAVY_LOSS_MIN_ROUND_BYTES {
                let round_loss_ratio = self.round_lost_bytes as f64 / round_total as f64;
                heavy_congestion = round_loss_ratio >= HEAVY_LOSS_RATIO
                    || (rtt_inflated && round_loss_ratio >= INFLATED_LOSS_RATIO);
            }
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
        }

        let bdp = self.bdp_bytes();
        let min_cwnd = self.min_cwnd();
        let headroom = self.ack_agg_headroom();

        match self.mode {
            Mode::Startup => {
                if !is_app_limited {
                    let startup_cap = if bdp > 0 {
                        bdp.saturating_mul(2)
                            .saturating_add(headroom)
                            .max(self.cwnd)
                    } else {
                        MAX_CWND
                    };
                    self.cwnd = self
                        .cwnd
                        .saturating_add(batch_acked)
                        .min(startup_cap)
                        .min(MAX_CWND);
                }
                if is_round_start {
                    if heavy_congestion && bdp > 0 {
                        self.mode = Mode::Drain;
                    } else if round_was_active && !is_app_limited {
                        let cur_bw = self.bw_window.max();
                        if (cur_bw as f64) >= (self.full_bw as f64) * STARTUP_GROWTH_RATIO {
                            self.full_bw = cur_bw;
                            self.rounds_without_gain = 0;
                        } else {
                            self.rounds_without_gain += 1;
                            if self.rounds_without_gain >= STARTUP_PLATEAU_ROUNDS && bdp > 0 {
                                self.mode = Mode::Drain;
                            }
                        }
                    }
                }
            }
            Mode::Drain => {
                let target = ((bdp as f64 * 0.80) as u64).max(min_cwnd);
                self.cwnd = target.clamp(min_cwnd, MAX_CWND);
                if in_flight <= bdp.max(min_cwnd) || is_round_start {
                    self.mode = Mode::ProbeBw { phase: 2 };
                }
            }
            Mode::ProbeBw { mut phase } => {
                if is_round_start && (heavy_congestion || round_was_active) {
                    if heavy_congestion {
                        let capped_bw = ((self.bw_window.max() as f64) * BACKOFF_FACTOR) as u64;
                        self.bw_window.cap(self.round_count, capped_bw);
                        self.cwnd = ((self.cwnd as f64) * BACKOFF_FACTOR) as u64;
                        phase = 1;
                        self.probe_up_floor = 0;
                    } else {
                        phase = (phase + 1) % PROBE_BW_GAINS.len();
                        self.probe_up_floor = if phase == 0 {
                            self.cwnd.saturating_add(4 * self.current_mtu)
                        } else {
                            0
                        };
                    }
                    self.mode = Mode::ProbeBw { phase };
                }

                let mut gain = PROBE_BW_GAINS[phase];
                if phase >= 2 && cruise_inflated {
                    gain = 1.0;
                }
                let bdp_after = self.bdp_bytes();
                let mut target = if bdp_after > 0 {
                    ((bdp_after as f64) * gain) as u64 + headroom
                } else {
                    self.config.initial_window
                };
                if phase == 0 && !is_app_limited {
                    target = target.max(self.probe_up_floor);
                }
                self.cwnd = target.clamp(min_cwnd, MAX_CWND);
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.round_lost_bytes = self.round_lost_bytes.saturating_add(lost_bytes);
        if is_persistent_congestion {
            self.cwnd = self.min_cwnd();
            self.bw_window.clear();
            self.mode = Mode::Startup;
            self.full_bw = 0;
            self.rounds_without_gain = 0;
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
            self.round_had_non_app_limited = false;
            self.probe_up_floor = 0;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(1200);
        self.cwnd = self.cwnd.clamp(self.min_cwnd(), MAX_CWND);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.cwnd;
        metrics.pacing_rate = Some(self.bw_window.max().saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_bbr(now: Instant) -> PeerBbr {
        PeerBbr::new(Arc::new(PeerBbrConfig::default()), now, 1452)
    }

    /// Simulates one RTT round of paced sending + batched ACKs delivered at `link_bps`.
    fn run_round(
        bbr: &mut PeerBbr,
        t: &mut Instant,
        next_pn: &mut u64,
        rtt: Duration,
        smoothed_rtt: Duration,
        link_bytes_per_sec: u64,
        loss_ratio: f64,
    ) {
        let cwnd = bbr.window();
        let target_send = cwnd
            .min(((u128::from(link_bytes_per_sec) * rtt.as_nanos()) / 1_000_000_000) as u64)
            .max(14_520);
        let round_start = *t;
        let pkt_bytes = 1452u64;
        let total_pkts = (target_send / pkt_bytes).max(1);
        let mut sent_times = Vec::with_capacity(total_pkts as usize);

        for i in 0..total_pkts {
            let sent_at =
                round_start + Duration::from_nanos((rtt.as_nanos() as u64 * i) / total_pkts);
            *next_pn += 1;
            bbr.on_sent(sent_at, pkt_bytes, *next_pn);
            sent_times.push((*next_pn, sent_at));
        }

        // Lossy packets are dropped via `on_congestion_event`; surviving packets arrive in
        // 10-packet ACK batches spaced after one RTT.
        let lose_every = if loss_ratio > 0.0 {
            ((1.0 / loss_ratio).round() as usize).max(1)
        } else {
            usize::MAX
        };
        let mut batch_count = 0usize;
        let ack_start = round_start + rtt;
        let mut last_ack_pn = None;

        for (idx, &(pn, sent_at)) in sent_times.iter().enumerate() {
            if lose_every != usize::MAX && (idx + 1) % lose_every == 0 {
                bbr.on_congestion_event(ack_start, sent_at, false, pkt_bytes);
                continue;
            }
            let ack_at =
                ack_start + Duration::from_nanos((rtt.as_nanos() as u64 * idx as u64) / total_pkts);
            bbr.record_ack_packet(sent_at, pkt_bytes, false, rtt, smoothed_rtt);
            last_ack_pn = Some(pn);
            batch_count += 1;
            if batch_count == 10 {
                bbr.on_end_acks(ack_at, 0, false, last_ack_pn);
                batch_count = 0;
            }
        }
        if batch_count > 0 {
            bbr.on_end_acks(round_start + rtt + rtt / 2, 0, false, last_ack_pn);
        }
        *t = round_start + rtt;
    }

    #[test]
    fn startup_measures_full_bandwidth_under_batched_acks() {
        let mut now = Instant::now();
        let mut bbr = new_bbr(now);
        let rtt = Duration::from_millis(27);
        let link_bps = 50_000_000u64; // 400 Mbps (BDP ~= 1.35 MB)
        let mut pn = 0u64;

        for _ in 0..8 {
            run_round(&mut bbr, &mut now, &mut pn, rtt, rtt, link_bps, 0.0);
        }

        let pacing_bps = bbr.metrics().pacing_rate.unwrap_or(0);
        assert!(
            pacing_bps >= 300_000_000,
            "expected Startup to discover ~400 Mbps link, got {pacing_bps} bps (cwnd={} B)",
            bbr.window()
        );
        assert!(
            bbr.window() >= 1_200_000,
            "expected cwnd >= BDP (~1.35 MB), got {}",
            bbr.window()
        );
    }

    #[test]
    fn sustains_high_cwnd_under_one_percent_random_wan_loss() {
        let mut now = Instant::now();
        let mut bbr = new_bbr(now);
        let rtt = Duration::from_millis(27);
        let link_bps = 50_000_000u64; // 400 Mbps
        let mut pn = 0u64;

        for _ in 0..16 {
            run_round(&mut bbr, &mut now, &mut pn, rtt, rtt, link_bps, 0.01);
        }

        assert!(
            bbr.window() >= 1_000_000,
            "1% random loss with flat RTT must not collapse cwnd (got {} B)",
            bbr.window()
        );
    }

    #[test]
    fn backs_off_under_heavy_loss_and_rtt_inflation() {
        let mut now = Instant::now();
        let mut bbr = new_bbr(now);
        let min_rtt = Duration::from_millis(27);
        let link_bps = 50_000_000u64;
        let mut pn = 0u64;

        for _ in 0..8 {
            run_round(&mut bbr, &mut now, &mut pn, min_rtt, min_rtt, link_bps, 0.0);
        }
        let peak_bw = bbr.bw_window.max();
        let peak_cwnd = bbr.window();
        assert!(peak_cwnd >= 1_000_000);

        // Force ProbeBw transition cleanly and inject heavy 8% loss + inflated RTT.
        bbr.mode = Mode::ProbeBw { phase: 2 };
        let inflated_rtt = Duration::from_millis(55);
        for _ in 0..3 {
            run_round(
                &mut bbr,
                &mut now,
                &mut pn,
                min_rtt,
                inflated_rtt,
                link_bps,
                0.08,
            );
        }

        assert!(
            bbr.bw_window.max() < peak_bw,
            "expected heavy loss + RTT inflation to scale down bw estimate (peak={peak_bw}, now={})",
            bbr.bw_window.max()
        );
        assert!(
            bbr.window() < peak_cwnd,
            "expected heavy loss + RTT inflation to shrink cwnd (peak={peak_cwnd}, now={})",
            bbr.window()
        );
    }

    #[test]
    fn persistent_congestion_resets_to_startup() {
        let now = Instant::now();
        let mut bbr = new_bbr(now);
        bbr.mode = Mode::ProbeBw { phase: 3 };
        bbr.cwnd = 2 * 1024 * 1024;
        bbr.bw_window.update(1, 50_000_000);

        bbr.on_congestion_event(now, now, true, 1452);

        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.window(), 4 * 1452);
        assert_eq!(bbr.bw_window.max(), 0);
    }

    #[test]
    fn probe_up_does_not_ratchet_per_ack_batch() {
        let mut now = Instant::now();
        let mut bbr = new_bbr(now);
        let rtt = Duration::from_millis(27);
        let link_bps = 50_000_000u64; // 400 Mbps
        let mut pn = 0u64;

        for _ in 0..8 {
            run_round(&mut bbr, &mut now, &mut pn, rtt, rtt, link_bps, 0.0);
        }

        bbr.mode = Mode::ProbeBw { phase: 7 };
        run_round(&mut bbr, &mut now, &mut pn, rtt, rtt, link_bps, 0.0);

        let max_expected =
            ((bbr.bdp_bytes() as f64) * 1.55) as u64 + bbr.ack_agg_headroom() + 4 * bbr.current_mtu;
        assert!(
            bbr.window() <= max_expected,
            "ProbeUp must not ratchet per ACK batch (cwnd={} B, max_expected={max_expected} B)",
            bbr.window()
        );
    }

    #[test]
    fn idle_app_limited_rounds_do_not_collapse_cwnd_on_resume() {
        let mut now = Instant::now();
        let mut bbr = new_bbr(now);
        let rtt = Duration::from_millis(27);
        let link_bps = 50_000_000u64; // 400 Mbps
        let mut pn = 0u64;

        for _ in 0..8 {
            run_round(&mut bbr, &mut now, &mut pn, rtt, rtt, link_bps, 0.0);
        }
        bbr.mode = Mode::ProbeBw { phase: 2 };

        for _ in 0..15 {
            now += Duration::from_secs(10);
            pn += 1;
            bbr.on_sent(now, 128, pn);
            let ack_at = now + rtt;
            bbr.record_ack_packet(now, 128, true, rtt, rtt);
            bbr.on_end_acks(ack_at, 0, true, Some(pn));
            now = ack_at;
        }

        now += Duration::from_millis(50);
        let burst_start = now;
        let pkt_bytes = 1452u64;
        for _ in 0..10 {
            pn += 1;
            bbr.on_sent(burst_start, pkt_bytes, pn);
        }
        let ack_at = burst_start + rtt;
        for _ in 0..10 {
            bbr.record_ack_packet(burst_start, pkt_bytes, false, rtt, rtt);
        }
        bbr.on_end_acks(ack_at, 0, false, Some(pn));

        assert!(
            bbr.bw_window.max() >= 35_000_000,
            "idle Ping rounds must not expire bw_window (bw={})",
            bbr.bw_window.max()
        );
        assert!(
            bbr.window() >= 1_000_000,
            "resuming after idle rounds must not collapse cwnd (cwnd={})",
            bbr.window()
        );
    }
}
