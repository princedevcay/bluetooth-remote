//! Command allow-list, enabled groups and rate limits (CTL-AUTHZ-001, CTL-API-001, CTL-AUTH-001).

use std::time::{Duration, Instant};

use crate::proto::{Command, Group, HOLD_CONFIRMED, Status};

/// Which groups the owner has switched on, on the laptop. The phone can never change this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    enabled: Vec<Group>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { enabled: Group::ALL.into_iter().filter(|g| g.on_by_default()).collect() }
    }
}

impl Policy {
    pub fn is_enabled(&self, g: Group) -> bool {
        self.enabled.contains(&g)
    }

    pub fn set(&mut self, g: Group, on: bool) {
        self.enabled.retain(|x| *x != g);
        if on {
            self.enabled.push(g);
        }
    }

    /// Default deny: unknown codes are not allowed, disabled groups are refused, power commands need
    /// the hold flag and every other command must carry a zero argument.
    pub fn check(&self, code: u8, arg: u8) -> Result<Command, Status> {
        let cmd = Command::from_code(code).ok_or(Status::NotAllowed)?;
        if !self.is_enabled(cmd.group()) {
            return Err(Status::GroupOff);
        }
        let arg_ok = if cmd.needs_hold() { arg == HOLD_CONFIRMED } else { arg == 0 };
        if !arg_ok {
            return Err(Status::BadRequest);
        }
        Ok(cmd)
    }
}

/// Token bucket with the clock passed in, so tests are deterministic.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    capacity: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(per_sec: u32, now: Instant) -> Self {
        let c = f64::from(per_sec);
        TokenBucket { capacity: c, per_sec: c, tokens: c, last: now }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_sec).min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Command rates from CTL-API-001: 10 per second for commands (pointer streams get their own 60 per
/// second bucket when that group is built).
pub const COMMANDS_PER_SEC: u32 = 10;

/// After 5 failed handshakes within a minute, refuse all handshakes for 5 minutes (CTL-AUTH-001).
#[derive(Debug, Default)]
pub struct HandshakeGuard {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
}

pub const MAX_FAILURES: usize = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub const LOCKOUT: Duration = Duration::from_secs(300);

impl HandshakeGuard {
    pub fn is_locked(&self, now: Instant) -> bool {
        matches!(self.locked_until, Some(t) if now < t)
    }

    /// Records a failure. Returns true when this failure starts a lockout.
    pub fn record_failure(&mut self, now: Instant) -> bool {
        self.failures.retain(|t| now.saturating_duration_since(*t) < FAILURE_WINDOW);
        self.failures.push(now);
        if self.failures.len() >= MAX_FAILURES {
            self.failures.clear();
            self.locked_until = Some(now + LOCKOUT);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_groups_start_off() {
        let p = Policy::default();
        for g in [Group::Pointer, Group::Typing, Group::Power, Group::Apps, Group::Files] {
            assert!(!p.is_enabled(g), "{g:?} must start off");
        }
        for g in [Group::Media, Group::Volume, Group::Slides, Group::Lock, Group::Status] {
            assert!(p.is_enabled(g));
        }
    }

    #[test]
    fn power_needs_group_and_hold_flag() {
        let mut p = Policy::default();
        let sleep = Command::PowerSleep.code();
        assert_eq!(p.check(sleep, HOLD_CONFIRMED), Err(Status::GroupOff));
        p.set(Group::Power, true);
        assert_eq!(p.check(sleep, 0), Err(Status::BadRequest));
        assert_eq!(p.check(sleep, HOLD_CONFIRMED), Ok(Command::PowerSleep));
    }

    #[test]
    fn bucket_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(2, t0);
        assert!(b.take(t0));
        assert!(b.take(t0));
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(600)));
    }
}
