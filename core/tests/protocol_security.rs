#![allow(clippy::unwrap_used)]
//! GATE-003 protocol security suite. Each test names the control it checks.
//! Pairing tests (CTL-AUTH-001 pairing window and code) are not here yet: the pairing method is
//! waiting on CHG-001 (see docs/pairing-change.md).

use std::time::{Duration, Instant};

use btremote_core::frame::{FrameError, FrameReader};
use btremote_core::policy::{HandshakeGuard, LOCKOUT, Policy};
use btremote_core::proto::{Body, Command, Group, HOLD_CONFIRMED, MAX_FRAME, Status, StatusReport};
use btremote_core::server::{Actions, Audit, AuditEvent, CloseReason, Connection, IDLE_TIMEOUT};
use btremote_core::session::{InitiatorHandshake, Keypair, Session};
use rand::{Rng, SeedableRng, rngs::StdRng};

#[derive(Default)]
struct FakeActions {
    ran: Vec<Command>,
}

impl Actions for FakeActions {
    fn run(&mut self, cmd: Command) -> Status {
        self.ran.push(cmd);
        Status::Ok
    }
    fn status(&mut self) -> StatusReport {
        StatusReport { battery_percent: 77, charging: false }
    }
}

#[derive(Default)]
struct Log(Vec<AuditEvent>);
impl Audit for Log {
    fn record(&mut self, e: AuditEvent) {
        self.0.push(e);
    }
}

struct World {
    laptop: Keypair,
    phone: Keypair,
    conn: Connection,
    policy: Policy,
    guard: HandshakeGuard,
    actions: FakeActions,
    log: Log,
    now: Instant,
}

impl World {
    fn new() -> World {
        let laptop = Keypair::generate().unwrap();
        let phone = Keypair::generate().unwrap();
        let now = Instant::now();
        let conn = Connection::new(laptop.clone(), *phone.public(), now);
        World {
            laptop,
            phone,
            conn,
            policy: Policy::default(),
            guard: HandshakeGuard::default(),
            actions: FakeActions::default(),
            log: Log::default(),
            now,
        }
    }

    fn feed(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>, CloseReason> {
        self.conn.on_frame(frame, self.now, &self.policy, &mut self.guard, &mut self.actions, &mut self.log)
    }

    fn reconnect(&mut self) {
        self.conn = Connection::new(self.laptop.clone(), *self.phone.public(), self.now);
    }

    /// Run a full handshake as the paired phone and return its session.
    fn connect(&mut self) -> Session {
        let (hs, first) = InitiatorHandshake::start(&self.phone, self.laptop.public()).unwrap();
        let reply = self.feed(&first).expect("handshake accepted");
        hs.finish(&reply[0]).expect("phone accepts laptop reply")
    }

    fn command(&mut self, phone: &mut Session, cmd: Command, arg: u8) -> Body {
        let (_, frame) = phone.seal(Body::Command { code: cmd.code(), arg }).unwrap();
        let out = self.feed(&frame).expect("connection stays open");
        phone.open(&out[0]).unwrap().body
    }
}

fn ok(ack: u64) -> Body {
    Body::Response { ack, status: Status::Ok }
}

#[test]
fn paired_phone_runs_allowed_commands() {
    let mut w = World::new();
    let mut phone = w.connect();
    assert_eq!(w.command(&mut phone, Command::MediaPlayPause, 0), ok(1));
    assert_eq!(w.command(&mut phone, Command::SlidesNext, 0), ok(2));
    assert_eq!(
        w.command(&mut phone, Command::StatusGet, 0),
        Body::Status { ack: 3, report: StatusReport { battery_percent: 77, charging: false } }
    );
    assert_eq!(w.actions.ran, vec![Command::MediaPlayPause, Command::SlidesNext]);
    assert!(w.log.0.contains(&AuditEvent::Connected));
}

/// THR-001 / CTL-AUTH-001: a device whose key is not pinned cannot open a session.
#[test]
fn unpaired_device_is_rejected() {
    let mut w = World::new();
    let stranger = Keypair::generate().unwrap();
    let (_, first) = InitiatorHandshake::start(&stranger, w.laptop.public()).unwrap();
    assert_eq!(w.feed(&first), Err(CloseReason::HandshakeFailed));
    assert!(w.actions.ran.is_empty());
    assert!(w.log.0.contains(&AuditEvent::HandshakeFailed));
}

/// THR-002: a phone talking to an impostor laptop (wrong static key) never gets a session.
#[test]
fn impostor_laptop_is_rejected_by_phone() {
    let w = World::new();
    let impostor = Keypair::generate().unwrap();
    // The phone pins the real laptop but an impostor answers.
    let (hs, first) = InitiatorHandshake::start(&w.phone, w.laptop.public()).unwrap();
    // The impostor cannot even read the first message without the real laptop key.
    let r = btremote_core::session::respond(&impostor, w.phone.public(), &first);
    assert!(r.is_err());
    // A reply built by an impostor that pins the phone is rejected by the phone.
    let (_, first2) = InitiatorHandshake::start(&w.phone, impostor.public()).unwrap();
    let (_, reply) = btremote_core::session::respond(&impostor, w.phone.public(), &first2).unwrap();
    assert!(hs.finish(&reply).is_err());
}

/// THR-003 / CTL-SES-001: replaying a captured command closes the session and does not run it twice.
#[test]
fn replayed_command_is_rejected() {
    let mut w = World::new();
    let mut phone = w.connect();
    let (_, frame) = phone.seal(Body::Command { code: Command::LockScreen.code(), arg: 0 }).unwrap();
    w.feed(&frame).unwrap();
    assert!(w.feed(&frame).is_err());
    assert_eq!(w.actions.ran, vec![Command::LockScreen]);
    assert!(!w.conn.is_open());
}

/// THR-003: a captured handshake replayed later opens nothing useful; old session frames fail.
#[test]
fn frames_from_an_old_session_fail_in_a_new_one() {
    let mut w = World::new();
    let mut old = w.connect();
    let (_, old_frame) = old.seal(Body::Command { code: Command::MediaNext.code(), arg: 0 }).unwrap();
    w.reconnect();
    let _new = w.connect();
    assert_eq!(w.feed(&old_frame), Err(CloseReason::Tampered));
    assert!(w.actions.ran.is_empty());
}

/// CTL-SES-001: out-of-order delivery is refused.
#[test]
fn reordered_commands_are_rejected() {
    let mut w = World::new();
    let mut phone = w.connect();
    let (_, first) = phone.seal(Body::Command { code: Command::MediaNext.code(), arg: 0 }).unwrap();
    let (_, second) = phone.seal(Body::Command { code: Command::MediaPrevious.code(), arg: 0 }).unwrap();
    assert!(w.feed(&second).is_err());
    assert!(w.feed(&first).is_err(), "connection is already closed");
    assert!(w.actions.ran.is_empty());
}

/// CTL-CRY-001 / CTL-ERR-001: flipping any byte closes the session.
#[test]
fn tampered_frame_closes_session() {
    for i in [0usize, 5, 20] {
        let mut w = World::new();
        let mut phone = w.connect();
        let (_, mut frame) = phone.seal(Body::Command { code: Command::LockScreen.code(), arg: 0 }).unwrap();
        let idx = i.min(frame.len() - 1);
        frame[idx] ^= 0x01;
        assert_eq!(w.feed(&frame), Err(CloseReason::Tampered));
        assert!(w.actions.ran.is_empty());
    }
}

/// CTL-INP-001: oversized frames are refused before the body is read.
#[test]
fn oversized_frames_are_refused() {
    let mut r = FrameReader::new();
    r.push(&((MAX_FRAME + 1) as u16).to_be_bytes());
    assert_eq!(r.next_frame(), Err(FrameError::TooLarge));
    let mut w = World::new();
    let _phone = w.connect();
    assert_eq!(w.feed(&vec![0u8; MAX_FRAME + 1]), Err(CloseReason::TooLarge));
}

/// CTL-AUTHZ-001: unknown command codes are refused and logged, never run.
#[test]
fn unknown_commands_are_refused() {
    let mut w = World::new();
    let mut phone = w.connect();
    for code in [0x00u8, 0x13, 0x7f, 0xff] {
        let (n, frame) = phone.seal(Body::Command { code, arg: 0 }).unwrap();
        let out = w.feed(&frame).unwrap();
        assert_eq!(phone.open(&out[0]).unwrap().body, Body::Response { ack: n, status: Status::NotAllowed });
    }
    assert!(w.actions.ran.is_empty());
    assert!(w.log.0.iter().any(|e| matches!(e, AuditEvent::Refused { status: Status::NotAllowed, .. })));
}

/// CTL-AUTHZ-001: groups that are off are refused; the phone cannot switch them on.
#[test]
fn disabled_groups_are_refused() {
    let mut w = World::new();
    let mut phone = w.connect();
    assert_eq!(
        w.command(&mut phone, Command::PowerShutdown, HOLD_CONFIRMED),
        Body::Response { ack: 1, status: Status::GroupOff }
    );
    w.policy.set(Group::Media, false);
    assert_eq!(w.command(&mut phone, Command::MediaNext, 0), Body::Response { ack: 2, status: Status::GroupOff });
    assert!(w.actions.ran.is_empty());
}

/// CTL-ERR-001: power commands without the hold flag are refused even when the group is on.
#[test]
fn power_needs_hold_flag() {
    let mut w = World::new();
    w.policy.set(Group::Power, true);
    let mut phone = w.connect();
    assert_eq!(w.command(&mut phone, Command::PowerSleep, 0), Body::Response { ack: 1, status: Status::BadRequest });
    assert_eq!(w.command(&mut phone, Command::PowerSleep, HOLD_CONFIRMED), ok(2));
    assert_eq!(w.actions.ran, vec![Command::PowerSleep]);
}

/// CTL-API-001: more than 10 commands in a second are rate limited.
#[test]
fn command_flood_is_rate_limited() {
    let mut w = World::new();
    let mut phone = w.connect();
    let mut limited = 0;
    for _ in 0..25 {
        if let Body::Response { status: Status::RateLimited, .. } = w.command(&mut phone, Command::VolumeUp, 0) {
            limited += 1;
        }
    }
    assert_eq!(w.actions.ran.len(), 10);
    assert_eq!(limited, 15);
    w.now += Duration::from_secs(1);
    assert_eq!(w.command(&mut phone, Command::VolumeUp, 0), ok(26));
}

/// CTL-AUTH-001: five failed handshakes in a minute lock the listener for five minutes.
#[test]
fn repeated_handshake_failures_lock_out() {
    let mut w = World::new();
    let stranger = Keypair::generate().unwrap();
    for _ in 0..5 {
        w.reconnect();
        let (_, first) = InitiatorHandshake::start(&stranger, w.laptop.public()).unwrap();
        assert_eq!(w.feed(&first), Err(CloseReason::HandshakeFailed));
    }
    assert!(w.log.0.contains(&AuditEvent::LockoutStarted));
    // Even the real phone is refused during the lockout.
    w.reconnect();
    let (_, first) = InitiatorHandshake::start(&w.phone, w.laptop.public()).unwrap();
    assert_eq!(w.feed(&first), Err(CloseReason::LockedOut));
    // After the lockout the real phone connects again.
    w.now += LOCKOUT;
    w.reconnect();
    let _ = w.connect();
    assert!(w.conn.is_open());
}

/// CTL-API-001: a connection that does not finish the handshake within 5 seconds is dropped.
#[test]
fn slow_handshake_times_out() {
    let mut w = World::new();
    w.now += Duration::from_secs(5);
    assert_eq!(w.conn.on_tick(w.now, &mut w.log), Err(CloseReason::HandshakeTimeout));
}

/// CTL-SES-001: sessions end after 15 minutes idle.
#[test]
fn idle_session_ends() {
    let mut w = World::new();
    let mut phone = w.connect();
    w.now += IDLE_TIMEOUT;
    let (_, frame) = phone.seal(Body::Command { code: Command::MediaNext.code(), arg: 0 }).unwrap();
    assert_eq!(w.feed(&frame), Err(CloseReason::Idle));
    assert!(w.actions.ran.is_empty());
}

/// CTL-ERR-001: the phone sending a laptop-only message type is a protocol violation.
#[test]
fn unexpected_message_type_closes() {
    let mut w = World::new();
    let mut phone = w.connect();
    let (_, frame) = phone.seal(Body::Response { ack: 1, status: Status::Ok }).unwrap();
    assert_eq!(w.feed(&frame), Err(CloseReason::Unexpected));
}

/// CTL-INP-001: random garbage never panics the companion, before or after the handshake.
/// (A short stand-in for cargo-fuzz, which is not installed on this machine yet.)
#[test]
fn random_frames_never_panic() {
    let mut rng = StdRng::seed_from_u64(0xB7_2026);
    for round in 0..20_000 {
        let mut w = World::new();
        let mut phone = if round % 2 == 0 { Some(w.connect()) } else { None };
        let len = rng.random_range(1..=MAX_FRAME + 8);
        let frame: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let r = w.feed(&frame);
        assert!(r.is_err(), "random bytes must never be accepted");
        assert!(w.actions.ran.is_empty());
        phone.take();
    }
    let mut r = FrameReader::new();
    for _ in 0..20_000 {
        let n = rng.random_range(0..64);
        let bytes: Vec<u8> = (0..n).map(|_| rng.random()).collect();
        r.push(&bytes);
        while let Ok(Some(_)) = r.next_frame() {}
        if r.next_frame().is_err() {
            r = FrameReader::new();
        }
    }
}
