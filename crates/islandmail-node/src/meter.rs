//! No writer can make this node spend more than its fair share. Each envelope and attachment is charged to the node
//! that wrote it, in wrap slots and stored bytes, and charges decay with `HALF_LIFE_MS`. A writer's share is `floor`,
//! or `SHARE` times the median level of the other writers if higher; a charge that would lift it above its share is
//! taken later, once its level has decayed enough. A refund (negative cost) is always taken.

use std::collections::HashMap;

use islandmail_core::keys::PublicKey;

pub const HALF_LIFE_MS: i64 = 10 * 60 * 1000;
pub const SHARE: f64 = 4.0;

/// Wrap slots, stored bytes.
pub type Cost = [f64; 2];

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Take,
    /// Not before this time (Unix ms).
    Later(i64),
    /// More than half the floor: it could never fit.
    Never,
}

#[derive(Default)]
pub struct Meter(HashMap<PublicKey, (Cost, i64)>);

impl Meter {
    fn level(&self, writer: &PublicKey, now: i64) -> Cost {
        let Some((cost, at)) = self.0.get(writer) else { return [0.0; 2] };
        let decay = 0.5f64.powf((now - at).max(0) as f64 / HALF_LIFE_MS as f64);
        cost.map(|c| c * decay)
    }

    /// Charges `cost` to `writer` if it fits its share among the other `writers`.
    pub fn charge(&mut self, writer: &PublicKey, cost: Cost, floor: Cost, writers: &[PublicKey], now: i64) -> Verdict {
        if (0..2).any(|i| 2.0 * cost[i] > floor[i]) {
            return Verdict::Never;
        }
        let level = self.level(writer, now);
        let mut half_lives = 0f64;
        for i in 0..2 {
            let mut others: Vec<f64> = writers.iter().filter(|w| *w != writer).map(|w| self.level(w, now)[i]).collect();
            others.sort_by(f64::total_cmp);
            let median = others.get(others.len().saturating_sub(1) / 2).copied().unwrap_or(0.0);
            let share = floor[i].max(SHARE * median);
            if cost[i] > 0.0 && level[i] + cost[i] > share {
                half_lives = half_lives.max((level[i] / (share - cost[i])).log2());
            }
        }
        if half_lives > 0.0 {
            return Verdict::Later(now + (half_lives * HALF_LIFE_MS as f64).ceil() as i64);
        }
        self.0.insert(*writer, (std::array::from_fn(|i| (level[i] + cost[i]).max(0.0)), now));
        Verdict::Take
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use islandmail_core::keys::Seed;

    const FLOOR: Cost = [6400.0, 10_000.0];

    fn writers(n: usize) -> Vec<PublicKey> {
        (0..n).map(|_| Seed::generate().public()).collect()
    }

    #[test]
    fn a_flood_is_taken_up_to_the_floor_then_later_and_then_taken() {
        let w = writers(3);
        let mut m = Meter::default();
        assert_eq!(m.charge(&w[0], [3201.0, 0.0], FLOOR, &w, 0), Verdict::Never);
        assert_eq!(m.charge(&w[0], [0.0, 5001.0], FLOOR, &w, 0), Verdict::Never);
        let taken = (0..1000).take_while(|_| m.charge(&w[0], [100.0, 10.0], FLOOR, &w, 0) == Verdict::Take).count();
        assert_eq!(taken, 64);
        let Verdict::Later(at) = m.charge(&w[0], [100.0, 10.0], FLOOR, &w, 0) else { panic!("not delayed") };
        assert!(at > 0 && at < HALF_LIFE_MS / 10, "{at}");
        assert!(matches!(m.charge(&w[0], [100.0, 10.0], FLOOR, &w, at - 1), Verdict::Later(_)));
        assert_eq!(m.charge(&w[0], [100.0, 10.0], FLOOR, &w, at), Verdict::Take);
        assert_eq!(m.charge(&w[1], [3200.0, 5000.0], FLOOR, &w, at), Verdict::Take, "other writers are not held up");
        assert_eq!(m.charge(&w[0], [-6400.0, -1000.0], FLOOR, &w, at), Verdict::Take, "a refund always is");
        assert_eq!(m.level(&w[0], at), [0.0, 0.0]);
    }

    #[test]
    fn a_drip_under_the_share_is_all_taken_and_any_rate_is_bounded_by_it() {
        let w = writers(2);
        let sustained = FLOOR[0] * std::f64::consts::LN_2 / HALF_LIFE_MS as f64;
        for (rate, all) in [(0.95 * sustained, true), (3.0 * sustained, false)] {
            let mut m = Meter::default();
            let (step, hours) = (60_000, 10);
            let mut spent = 0.0;
            for t in (0..hours * 3_600_000).step_by(step) {
                if m.charge(&w[0], [rate * step as f64, 0.0], FLOOR, &w, t) == Verdict::Take {
                    spent += rate * step as f64;
                } else {
                    assert!(!all, "a drip under the share was delayed at {t} ms");
                }
            }
            assert!(spent <= FLOOR[0] + sustained * (hours * 3_600_000) as f64, "{spent}");
        }
    }

    #[test]
    fn the_share_follows_the_median_of_the_other_writers() {
        let w = writers(5);
        let mut m = Meter::default();
        for x in &w[1..4] {
            for _ in 0..6 {
                assert_eq!(m.charge(x, [0.0, 1000.0], FLOOR, &w, 0), Verdict::Take);
            }
        }
        let taken = (0..1000).take_while(|_| m.charge(&w[0], [0.0, 1000.0], FLOOR, &w, 0) == Verdict::Take).count();
        assert_eq!(taken, 24, "4 x the median (6000 bytes), above the floor of 10000");
        let alone = [w[0]];
        let mut m = Meter::default();
        let taken = (0..1000).take_while(|_| m.charge(&w[0], [0.0, 1000.0], FLOOR, &alone, 0) == Verdict::Take).count();
        assert_eq!(taken, 10, "a writer's own level never raises its share");
    }
}
