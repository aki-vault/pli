use std::collections::HashMap;
use std::sync::Mutex;

const WINDOW_SECONDS: i64 = 3_600;

#[derive(Default)]
pub(crate) struct RateLimit {
    hits: Mutex<HashMap<String, Vec<(i64, usize)>>>,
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
        hits.retain(|_, shares| {
            shares.retain(|&(time, _)| time > now - WINDOW_SECONDS);
            !shares.is_empty()
        });
        let shares = hits.entry(key.to_string()).or_default();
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
}
