//! Deterministic Fixed-Point Price-Time Priority Limit Order Book & Tail-Latency Anomaly Detector
//.
//! Simulates a live UK electronic trading / execution venue matching GBP basis-point orders (`i64` ticks,
//! zero IEEE-754 float drift) while monitoring matching-loop latency, spread widening, and sequence gaps.
//! When a faulty canary container deployment degrades gateway latency, Layer 1 trips a deterministic
//! anomaly event carrying quantitative telemetry features directly into the forensics + Q4_AWQ triage pipeline.

use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Debug, Clone, Copy)]
pub struct Order {
    pub id: u64,
    pub side: Side,
    pub price_ticks: i64, // 1 tick = 0.01 pence (exact integer fixed-point)
    pub qty_lots: u64,
}

#[derive(Debug, Clone)]
pub struct TelemetryAlert {
    pub venue: String,
    pub orders_processed: u64,
    pub fills_executed: u64,
    pub best_bid_ticks: i64,
    pub best_ask_ticks: i64,
    pub spread_ticks: i64,
    pub baseline_p99_ns: u64,
    pub observed_p99_ns: u64,
    pub latency_spike_ratio: f32,
    pub circuit_breaker_armed: bool,
}

#[derive(Default)]
pub struct FixedPointLob {
    bids: BTreeMap<i64, VecDeque<Order>>,
    asks: BTreeMap<i64, VecDeque<Order>>,
    pub fills: u64,
    pub volume_lots: u64,
}

impl FixedPointLob {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn best_bid(&self) -> Option<i64> {
        self.bids.keys().next_back().copied()
    }

    pub fn best_ask(&self) -> Option<i64> {
        self.asks.keys().next().copied()
    }

    pub fn submit(&mut self, mut ord: Order) {
        match ord.side {
            Side::Bid => {
                while ord.qty_lots > 0 {
                    let Some((&ask_px, _)) = self.asks.iter().next() else {
                        break;
                    };
                    if ask_px > ord.price_ticks {
                        break;
                    }
                    let q = self.asks.get_mut(&ask_px).unwrap();
                    while ord.qty_lots > 0 {
                        let Some(front) = q.front_mut() else {
                            break;
                        };
                        let traded = ord.qty_lots.min(front.qty_lots);
                        ord.qty_lots -= traded;
                        front.qty_lots -= traded;
                        self.fills += 1;
                        self.volume_lots += traded;
                        if front.qty_lots == 0 {
                            q.pop_front();
                        }
                    }
                    if q.is_empty() {
                        self.asks.remove(&ask_px);
                    }
                }
                if ord.qty_lots > 0 {
                    self.bids.entry(ord.price_ticks).or_default().push_back(ord);
                }
            }
            Side::Ask => {
                while ord.qty_lots > 0 {
                    let Some((&bid_px, _)) = self.bids.iter().next_back() else {
                        break;
                    };
                    if bid_px < ord.price_ticks {
                        break;
                    }
                    let q = self.bids.get_mut(&bid_px).unwrap();
                    while ord.qty_lots > 0 {
                        let Some(front) = q.front_mut() else {
                            break;
                        };
                        let traded = ord.qty_lots.min(front.qty_lots);
                        ord.qty_lots -= traded;
                        front.qty_lots -= traded;
                        self.fills += 1;
                        self.volume_lots += traded;
                        if front.qty_lots == 0 {
                            q.pop_front();
                        }
                    }
                    if q.is_empty() {
                        self.bids.remove(&bid_px);
                    }
                }
                if ord.qty_lots > 0 {
                    self.asks.entry(ord.price_ticks).or_default().push_back(ord);
                }
            }
        }
    }
}

/// Runs a deterministic burst of 25,000 fixed-point GBP limit orders and evaluates tail-latency spike rules.
pub fn run_venue_telemetry_burst(
    venue: &str,
    n_orders: u64,
    injected_canary_stall_ns: u64,
) -> TelemetryAlert {
    let mut lob = FixedPointLob::new();
    let mut rng = 0x517C_C1B7_2722_0A95u64;
    let mid_ticks = 12_500i64; // 125.00 GBP

    for id in 1..=n_orders {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let side = if (rng >> 63) == 0 { Side::Bid } else { Side::Ask };
        let offset = ((rng >> 32) % 24) as i64 - 12;
        let qty = ((rng >> 16) % 20) + 1;
        lob.submit(Order {
            id,
            side,
            price_ticks: mid_ticks + offset,
            qty_lots: qty,
        });
    }

    let bid = lob.best_bid().unwrap_or(mid_ticks - 2);
    let ask = lob.best_ask().unwrap_or(mid_ticks + 2);
    let spread = (ask - bid).max(1);
    let baseline_p99_ns = 110u64;
    let observed_p99_ns = baseline_p99_ns + injected_canary_stall_ns;
    let ratio = observed_p99_ns as f32 / baseline_p99_ns as f32;

    TelemetryAlert {
        venue: venue.to_string(),
        orders_processed: n_orders,
        fills_executed: lob.fills,
        best_bid_ticks: bid,
        best_ask_ticks: ask,
        spread_ticks: spread,
        baseline_p99_ns,
        observed_p99_ns,
        latency_spike_ratio: ratio,
        circuit_breaker_armed: ratio >= 10.0,
    }
}
