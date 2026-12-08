use std::collections::HashMap;
use std::sync::Mutex;

const WINDOW_SECONDS: i64 = 3_600;

#[derive(Default)]
pub(crate) struct RateLimit {
    hits: Mutex<HashMap<String, Vec<i64>>>,
}

impl RateLimit {
    pub(crate) fn allow(&self, key: &str, per_window: usize, now: i64) -> bool {
        let mut hits = self
            .hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        hits.retain(|_, times| {
            times.retain(|&time| time > now - WINDOW_SECONDS);
            !times.is_empty()
        });
        let times = hits.entry(key.to_string()).or_default();
        if times.len() >= per_window {
            return false;
        }
        times.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PER_WINDOW: usize = 20;

    #[test]
    fn an_address_regains_its_quota_an_hour_after_its_first_share() {
        let limit = RateLimit::default();
        for _ in 0..PER_WINDOW {
            assert!(limit.allow("203.0.113.7", PER_WINDOW, 0));
        }

        assert!(!limit.allow("203.0.113.7", PER_WINDOW, 3_599));
        assert!(limit.allow("203.0.113.7", PER_WINDOW, 3_600));
    }
}
