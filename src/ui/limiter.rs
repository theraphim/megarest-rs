//! Sliding-window login rate limiter (`15m`, 20 IP / 10 `(username, IP)`, 4096-key prune).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::users::normalize_username;

pub const DEFAULT_LOGIN_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_MAX_IP_FAILURES: usize = 20;
pub const DEFAULT_MAX_ACCOUNT_FAILURES: usize = 10;
const MAX_LIMITER_KEYS: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct LoginLimiterOptions {
    pub window: Duration,
    pub max_ip_failures: usize,
    pub max_account_failures: usize,
}

impl Default for LoginLimiterOptions {
    fn default() -> Self {
        Self {
            window: DEFAULT_LOGIN_WINDOW,
            max_ip_failures: DEFAULT_MAX_IP_FAILURES,
            max_account_failures: DEFAULT_MAX_ACCOUNT_FAILURES,
        }
    }
}

pub struct LoginLimiter {
    opts: LoginLimiterOptions,
    entries: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(LoginLimiterOptions::default())
    }
}

impl LoginLimiter {
    pub fn new(opts: LoginLimiterOptions) -> Self {
        Self {
            opts,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn allowed(&self, now: Instant, ip: &str, account: &str) -> bool {
        let mut guard = self.entries.lock();
        let cutoff = now.checked_sub(self.opts.window);

        if !ip.is_empty() && self.opts.max_ip_failures > 0 {
            let ip_key = format!("ip:{ip}");
            if Self::prune_key_len(&mut guard, &ip_key, cutoff) >= self.opts.max_ip_failures {
                return false;
            }
        }

        if self.opts.max_account_failures > 0
            && let Some(acct_key) = account_limit_key(ip, account)
            && Self::prune_key_len(&mut guard, &acct_key, cutoff) >= self.opts.max_account_failures
        {
            return false;
        }
        true
    }

    pub fn record_failure(&self, now: Instant, ip: &str, account: &str) {
        let mut guard = self.entries.lock();
        let cutoff = now.checked_sub(self.opts.window);

        if guard.len() > MAX_LIMITER_KEYS {
            Self::prune_all(&mut guard, cutoff);
        }

        if !ip.is_empty() && self.opts.max_ip_failures > 0 {
            let ip_key = format!("ip:{ip}");
            Self::prune_key_len(&mut guard, &ip_key, cutoff);
            guard.entry(ip_key).or_default().push_back(now);
        }

        if self.opts.max_account_failures > 0
            && let Some(acct_key) = account_limit_key(ip, account)
        {
            Self::prune_key_len(&mut guard, &acct_key, cutoff);
            guard.entry(acct_key).or_default().push_back(now);
        }
    }

    pub fn reset_account(&self, ip: &str, account: &str) {
        let Some(acct_key) = account_limit_key(ip, account) else {
            return;
        };
        self.entries.lock().remove(&acct_key);
    }

    pub fn reset_ip(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        self.entries.lock().remove(&format!("ip:{ip}"));
    }

    fn prune_key_len(
        map: &mut HashMap<String, VecDeque<Instant>>,
        key: &str,
        cutoff: Option<Instant>,
    ) -> usize {
        let Some(q) = map.get_mut(key) else {
            return 0;
        };
        if let Some(c) = cutoff {
            while q.front().is_some_and(|t| *t < c) {
                q.pop_front();
            }
        }
        if q.is_empty() {
            map.remove(key);
            0
        } else {
            q.len()
        }
    }

    fn prune_all(map: &mut HashMap<String, VecDeque<Instant>>, cutoff: Option<Instant>) {
        let Some(c) = cutoff else {
            return;
        };
        map.retain(|_, q| {
            while q.front().is_some_and(|t| *t < c) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
}

fn account_limit_key(ip: &str, account: &str) -> Option<String> {
    let u = normalize_username(account);
    if u.is_empty() {
        None
    } else {
        Some(format!("acct:{u}|{ip}"))
    }
}
