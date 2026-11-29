//! Laptop-side connection state machine, free of any I/O so it can be tested exactly
//! (GATE-003). The transport (Wi-Fi TCP now, BLE next) feeds it frames and clock ticks and sends
//! whatever it returns. Any error closes the connection (fail closed, CTL-ERR-001).

use std::time::{Duration, Instant};

use crate::pairing::{LaptopPairing, LaptopStep, PairingWindow};
use crate::policy::{COMMANDS_PER_SEC, HandshakeGuard, Policy, TokenBucket};
use crate::proto::{Body, Command, Group, Status, StatusReport};
use crate::session::{self, Keypair, MODE_PAIR, MODE_SESSION, PublicKey, Session, SessionError};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Time allowed for the whole pairing exchange once the phone starts it (the code was typed before).
pub const PAIRING_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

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
    PairingFailed,
    /// A phone was paired. The key itself is not logged.
    Paired,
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
    Pairing { lp: Box<LaptopPairing>, deadline: Instant },
    Open { session: Box<Session>, last_activity: Instant, bucket: TokenBucket },
    Closed,
}

pub struct Connection {
    local: Keypair,
    pinned_phone: Option<PublicKey>,
    window: Option<PairingWindow>,
    paired: Option<PublicKey>,
    state: State,
}

impl Connection {
    /// A normal connection: only the pinned phone can open a session. No pairing possible.
    pub fn new(local: Keypair, pinned_phone: Option<PublicKey>, now: Instant) -> Connection {
        Connection {
            local,
            pinned_phone,
            window: None,
            paired: None,
            state: State::AwaitingHandshake { deadline: now + HANDSHAKE_TIMEOUT },
        }
    }

    /// A pairing connection, created only while the owner has a pairing window open on the laptop.
    /// Accepts the pairing exchange and nothing else.
    pub fn for_pairing(local: Keypair, window: PairingWindow, now: Instant) -> Connection {
        Connection {
            local,
            pinned_phone: None,
            window: Some(window),
            paired: None,
            state: State::AwaitingHandshake { deadline: now + HANDSHAKE_TIMEOUT },
        }
    }

    /// After a successful pairing: the phone key to pin. The connection is closed by then.
    pub fn take_paired(&mut self) -> Option<PublicKey> {
        self.paired.take()
    }

    /// Gives the pairing window back (used or not), so the caller can see whether it is still open.
    pub fn take_window(&mut self) -> Option<PairingWindow> {
        self.window.take()
    }

    fn pairing_failed<A: Audit>(&mut self, now: Instant, guard: &mut HandshakeGuard, audit: &mut A) -> CloseReason {
        audit.record(AuditEvent::PairingFailed);
        if guard.record_failure(now) {
            audit.record(AuditEvent::LockoutStarted);
        }
        self.close(CloseReason::HandshakeFailed, audit)
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open { .. })
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    fn close<A: Audit>(&mut self, reason: CloseReason, audit: &mut A) -> CloseReason {
        self.state = State::Closed;
        audit.record(AuditEvent::Closed(reason));
        reason
    }

    /// Call regularly (for example once a second). Enforces the handshake and idle timeouts.
    pub fn on_tick<A: Audit>(&mut self, now: Instant, audit: &mut A) -> Result<(), CloseReason> {
        match &self.state {
            State::AwaitingHandshake { deadline } | State::Pairing { deadline, .. } if now >= *deadline => {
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
                if frame.first() == Some(&MODE_PAIR) {
                    let Some(window) = self.window.as_mut() else {
                        return Err(self.pairing_failed(now, guard, audit));
                    };
                    return match LaptopPairing::start(window, &frame[1..], now) {
                        Ok((lp, b)) => {
                            self.state = State::Pairing { lp: Box::new(lp), deadline: now + PAIRING_EXCHANGE_TIMEOUT };
                            Ok(vec![b])
                        }
                        Err(_) => Err(self.pairing_failed(now, guard, audit)),
                    };
                }
                let pinned = match (frame.first(), self.pinned_phone, &self.window) {
                    (Some(&MODE_SESSION), Some(k), None) => k,
                    _ => {
                        audit.record(AuditEvent::HandshakeFailed);
                        if guard.record_failure(now) {
                            audit.record(AuditEvent::LockoutStarted);
                        }
                        return Err(self.close(CloseReason::HandshakeFailed, audit));
                    }
                };
                match session::respond(&self.local, &pinned, frame) {
                    Ok((session, reply)) => {
                        self.state = State::Open {
                            session: Box::new(session),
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
            State::Pairing { lp, .. } => match lp.step(&self.local, frame) {
                Ok(LaptopStep::Send(m)) => Ok(vec![m]),
                Ok(LaptopStep::Paired { phone, confirm }) => {
                    self.paired = Some(phone);
                    audit.record(AuditEvent::Paired);
                    self.state = State::Closed;
                    Ok(vec![confirm])
                }
                Err(_) => Err(self.pairing_failed(now, guard, audit)),
            },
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
