use std::collections::HashMap;
use std::sync::Mutex;

const WINDOW_SECONDS: i64 = 3_600;

#[derive(Default)]
pub(crate) struct RateLimit {
    hits: Mutex<Hits>,
}

#[derive(Default)]
struct Hits {
    by_address: HashMap<String, Vec<(i64, usize)>>,
    swept_at: i64,
}

pub(crate) struct Quota {
    pub(crate) shares: usize,
    pub(crate) bytes: usize,
}

impl RateLimit {
    pub(crate) fn allow(&self, key: &str, bytes: usize, quota: &Quota, now: i64) -> bool {
        let mut hits = self
            .hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let window_start = now - WINDOW_SECONDS;
        let recent = |&(time, _): &(i64, usize)| time > window_start;
        if hits.swept_at <= window_start {
            hits.by_address.retain(|_, shares| {
                shares.retain(recent);
                !shares.is_empty()
            });
            hits.swept_at = now;
        }
        let shares = hits.by_address.entry(key.to_string()).or_default();
        shares.retain(recent);
        let sent: usize = shares.iter().map(|&(_, bytes)| bytes).sum();
        if shares.len() >= quota.shares || sent + bytes > quota.bytes {
            return false;
        }
        shares.push((now, bytes));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTA: Quota = Quota {
        shares: 20,
        bytes: 100,
    };

    #[test]
    fn an_address_regains_its_quota_an_hour_after_its_first_share() {
        let limit = RateLimit::default();
        for _ in 0..QUOTA.shares {
            assert!(limit.allow("203.0.113.7", 1, &QUOTA, 0));
        }

        assert!(!limit.allow("203.0.113.7", 1, &QUOTA, 3_599));
        assert!(limit.allow("203.0.113.7", 1, &QUOTA, 3_600));
    }

    #[test]
    fn an_address_regains_its_quota_between_two_sweeps() {
        let limit = RateLimit::default();
        assert!(limit.allow("198.51.100.4", 1, &QUOTA, 0));
        for _ in 0..QUOTA.shares {
            assert!(limit.allow("203.0.113.7", 1, &QUOTA, 1_000));
        }
        assert!(limit.allow("198.51.100.4", 1, &QUOTA, 3_600));

        let within_the_hour = limit.allow("203.0.113.7", 1, &QUOTA, 4_599);
        let an_hour_later = limit.allow("203.0.113.7", 1, &QUOTA, 4_600);

        assert!(!within_the_hour);
        assert!(an_hour_later);
    }

    #[test]
    fn a_silent_address_waits_for_the_hourly_sweep_to_be_forgotten() {
        let limit = RateLimit::default();
        assert!(limit.allow("203.0.113.7", 1, &QUOTA, 1_000));
        assert!(limit.allow("198.51.100.4", 1, &QUOTA, 3_600));

        assert!(limit.allow("198.51.100.4", 1, &QUOTA, 4_700));
        let before_sweep = addresses(&limit);
        assert!(limit.allow("192.0.2.1", 1, &QUOTA, 7_200));
        let after_sweep = addresses(&limit);

        assert_eq!(before_sweep, ["198.51.100.4", "203.0.113.7"]);
        assert_eq!(after_sweep, ["192.0.2.1", "198.51.100.4"]);
    }

    fn addresses(limit: &RateLimit) -> Vec<String> {
        let hits = limit.hits.lock().unwrap();
        let mut addresses: Vec<String> = hits.by_address.keys().cloned().collect();
        addresses.sort();
        addresses
    }
}
