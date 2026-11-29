//! Laptop-side connection state machine, free of any I/O so it can be tested exactly
//! (GATE-003). The transport (Wi-Fi TCP now, BLE next) feeds it frames and clock ticks and sends
//! whatever it returns. Any error closes the connection (fail closed, CTL-ERR-001).

use std::time::{Duration, Instant};

use crate::policy::{COMMANDS_PER_SEC, HandshakeGuard, Policy, TokenBucket};
use crate::proto::{Body, Command, Group, Status, StatusReport};
use crate::session::{self, Keypair, PublicKey, Session, SessionError};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// What the laptop can actually do. Implemented per OS; never given a shell.
pub trait Actions {
    fn run(&mut self, cmd: Command) -> Status;
    fn status(&mut self) -> StatusReport;
}

/// Content-free audit events (CTL-LOG-001, CTL-DATA-001): names and results, never arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditEvent {
    Connected,
    Closed(CloseReason),
    HandshakeFailed,
    LockoutStarted,
    Command { name: &'static str, group: Group, status: Status },
    Refused { code: u8, status: Status },
}

pub trait Audit {
    fn record(&mut self, event: AuditEvent);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    LockedOut,
    HandshakeFailed,
    HandshakeTimeout,
    Idle,
    Tampered,
    Replay,
    Schema,
    TooLarge,
    Unexpected,
}

impl CloseReason {
    pub fn name(self) -> &'static str {
        match self {
            CloseReason::LockedOut => "locked_out",
            CloseReason::HandshakeFailed => "handshake_failed",
            CloseReason::HandshakeTimeout => "handshake_timeout",
            CloseReason::Idle => "idle",
            CloseReason::Tampered => "tampered",
            CloseReason::Replay => "replay",
            CloseReason::Schema => "schema",
            CloseReason::TooLarge => "too_large",
            CloseReason::Unexpected => "unexpected",
        }
    }
}

impl From<SessionError> for CloseReason {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::Handshake => CloseReason::HandshakeFailed,
            SessionError::Tampered | SessionError::Crypto => CloseReason::Tampered,
            SessionError::Schema => CloseReason::Schema,
            SessionError::Replay => CloseReason::Replay,
            SessionError::TooLarge => CloseReason::TooLarge,
        }
    }
}

enum State {
    AwaitingHandshake { deadline: Instant },
    Open { session: Session, last_activity: Instant, bucket: TokenBucket },
    Closed,
}

pub struct Connection {
    local: Keypair,
    pinned_phone: PublicKey,
    state: State,
}

impl Connection {
    pub fn new(local: Keypair, pinned_phone: PublicKey, now: Instant) -> Connection {
        Connection { local, pinned_phone, state: State::AwaitingHandshake { deadline: now + HANDSHAKE_TIMEOUT } }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open { .. })
    }

    fn close<A: Audit>(&mut self, reason: CloseReason, audit: &mut A) -> CloseReason {
        self.state = State::Closed;
        audit.record(AuditEvent::Closed(reason));
        reason
    }

    /// Call regularly (for example once a second). Enforces the handshake and idle timeouts.
    pub fn on_tick<A: Audit>(&mut self, now: Instant, audit: &mut A) -> Result<(), CloseReason> {
        match &self.state {
            State::AwaitingHandshake { deadline } if now >= *deadline => {
                Err(self.close(CloseReason::HandshakeTimeout, audit))
            }
            State::Open { last_activity, .. } if now.saturating_duration_since(*last_activity) >= IDLE_TIMEOUT => {
                Err(self.close(CloseReason::Idle, audit))
            }
            State::Closed => Err(CloseReason::Unexpected),
            _ => Ok(()),
        }
    }

    /// Handle one complete frame. Returns frames to send back, or the reason the connection must
    /// now be closed.
    pub fn on_frame<X: Actions, A: Audit>(
        &mut self,
        frame: &[u8],
        now: Instant,
        policy: &Policy,
        guard: &mut HandshakeGuard,
        actions: &mut X,
        audit: &mut A,
    ) -> Result<Vec<Vec<u8>>, CloseReason> {
        self.on_tick(now, audit)?;
        match &mut self.state {
            State::Closed => Err(CloseReason::Unexpected),
            State::AwaitingHandshake { .. } => {
                if guard.is_locked(now) {
                    return Err(self.close(CloseReason::LockedOut, audit));
                }
                match session::respond(&self.local, &self.pinned_phone, frame) {
                    Ok((session, reply)) => {
                        self.state = State::Open {
                            session,
                            last_activity: now,
                            bucket: TokenBucket::new(COMMANDS_PER_SEC, now),
                        };
                        audit.record(AuditEvent::Connected);
                        Ok(vec![reply])
                    }
                    Err(_) => {
                        audit.record(AuditEvent::HandshakeFailed);
                        if guard.record_failure(now) {
                            audit.record(AuditEvent::LockoutStarted);
                        }
                        Err(self.close(CloseReason::HandshakeFailed, audit))
                    }
                }
            }
            State::Open { session, last_activity, bucket } => {
                let msg = match session.open(frame) {
                    Ok(m) => m,
                    Err(e) => return Err(self.close(e.into(), audit)),
                };
                *last_activity = now;
                let reply = match msg.body {
                    Body::Ping => Body::Pong,
                    Body::Command { code, arg } => {
                        if !bucket.take(now) {
                            audit.record(AuditEvent::Refused { code, status: Status::RateLimited });
                            Body::Response { ack: msg.counter, status: Status::RateLimited }
                        } else {
                            match policy.check(code, arg) {
                                Err(status) => {
                                    audit.record(AuditEvent::Refused { code, status });
                                    Body::Response { ack: msg.counter, status }
                                }
                                Ok(Command::StatusGet) => {
                                    let report = actions.status();
                                    audit.record(AuditEvent::Command {
                                        name: Command::StatusGet.name(),
                                        group: Group::Status,
                                        status: Status::Ok,
                                    });
                                    Body::Status { ack: msg.counter, report }
                                }
                                Ok(cmd) => {
                                    let status = actions.run(cmd);
                                    audit.record(AuditEvent::Command { name: cmd.name(), group: cmd.group(), status });
                                    Body::Response { ack: msg.counter, status }
                                }
                            }
                        }
                    }
                    // The phone never sends responses; treat it as a protocol violation.
                    Body::Response { .. } | Body::Status { .. } | Body::Pong => {
                        return Err(self.close(CloseReason::Unexpected, audit));
                    }
                };
                let State::Open { session, .. } = &mut self.state else {
                    return Err(CloseReason::Unexpected);
                };
                match session.seal(reply) {
                    Ok((_, out)) => Ok(vec![out]),
                    Err(e) => Err(self.close(e.into(), audit)),
                }
            }
        }
    }
}
