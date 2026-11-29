#![allow(clippy::unwrap_used)]
//! GATE-003 pairing tests for CTL-AUTH-001 as changed by CHG-001 (typed code, SPAKE2, Noise XXpsk3)
//! and THR-002 / THR-018.

use std::time::Instant;

use btremote_core::pairing::{LaptopPairing, LaptopStep, PairingWindow, PhonePairing, WINDOW};
use btremote_core::policy::{HandshakeGuard, Policy};
use btremote_core::proto::{Body, Command, Status, StatusReport};
use btremote_core::server::{Actions, Audit, AuditEvent, CloseReason, Connection, PAIRING_EXCHANGE_TIMEOUT};
use btremote_core::session::{InitiatorHandshake, Keypair, PublicKey};

struct Noop;
impl Actions for Noop {
    fn run(&mut self, _: Command) -> Status {
        Status::Ok
    }
    fn status(&mut self) -> StatusReport {
        StatusReport { battery_percent: 50, charging: true }
    }
}

#[derive(Default)]
struct Log(Vec<AuditEvent>);
impl Audit for Log {
    fn record(&mut self, e: AuditEvent) {
        self.0.push(e);
    }
}

struct Laptop {
    key: Keypair,
    conn: Connection,
    guard: HandshakeGuard,
    log: Log,
    now: Instant,
}

impl Laptop {
    /// Opens a pairing window and returns the code shown on screen.
    fn open_window() -> (Laptop, String) {
        let key = Keypair::generate().unwrap();
        let now = Instant::now();
        let window = PairingWindow::open(now).unwrap();
        let code = window.code().to_string();
        let conn = Connection::for_pairing(key.clone(), window, now);
        (Laptop { key, conn, guard: HandshakeGuard::default(), log: Log::default(), now }, code)
    }

    fn feed(&mut self, f: &[u8]) -> Result<Vec<Vec<u8>>, CloseReason> {
        self.conn.on_frame(f, self.now, &Policy::default(), &mut self.guard, &mut Noop, &mut self.log)
    }
}

/// Runs the full exchange. Returns what the phone pinned and what the laptop pinned.
fn pair(laptop: &mut Laptop, phone_key: &Keypair, typed: &str) -> (Option<PublicKey>, Option<PublicKey>) {
    let (mut phone, first) = PhonePairing::start(typed, phone_key.clone()).unwrap();
    let mut outgoing = Some(first);
    let mut phone_pinned = None;
    while let Some(msg) = outgoing.take() {
        let Ok(replies) = laptop.feed(&msg) else { break };
        let Some(reply) = replies.into_iter().next() else { break };
        match phone.step(&reply) {
            Ok((next, pinned)) => {
                outgoing = next;
                phone_pinned = pinned;
            }
            Err(_) => break,
        }
    }
    (phone_pinned, laptop.conn.take_paired())
}

#[test]
fn right_code_pairs_both_sides_and_session_works() {
    let (mut laptop, code) = Laptop::open_window();
    let phone = Keypair::generate().unwrap();
    let (phone_pinned, laptop_pinned) = pair(&mut laptop, &phone, &code);
    assert_eq!(phone_pinned, Some(*laptop.key.public()));
    assert_eq!(laptop_pinned, Some(*phone.public()));
    assert!(laptop.log.0.contains(&AuditEvent::Paired));

    // The pinned keys now open a normal session.
    let mut conn = Connection::new(laptop.key.clone(), laptop_pinned, laptop.now);
    let (hs, first) = InitiatorHandshake::start(&phone, &phone_pinned.unwrap()).unwrap();
    let mut log = Log::default();
    let reply = conn.on_frame(&first, laptop.now, &Policy::default(), &mut HandshakeGuard::default(), &mut Noop, &mut log).unwrap();
    let mut s = hs.finish(&reply[0]).unwrap();
    let (_, f) = s.seal(Body::Command { code: Command::StatusGet.code(), arg: 0 }).unwrap();
    let out = conn.on_frame(&f, laptop.now, &Policy::default(), &mut HandshakeGuard::default(), &mut Noop, &mut log).unwrap();
    assert!(matches!(s.open(&out[0]).unwrap().body, Body::Status { .. }));
}

/// THR-018: a wrong code pins nothing on either side and uses up the window.
#[test]
fn wrong_code_pins_nothing_and_closes_window() {
    let (mut laptop, code) = Laptop::open_window();
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let phone = Keypair::generate().unwrap();
    assert_eq!(pair(&mut laptop, &phone, wrong), (None, None));
    assert!(laptop.log.0.contains(&AuditEvent::PairingFailed));
    let window = laptop.conn.take_window().unwrap();
    assert!(!window.is_open(laptop.now), "one attempt per window");
}

/// CTL-AUTH-001: one attempt per window, even with the right code afterwards.
#[test]
fn second_attempt_in_same_window_is_refused() {
    let (mut laptop, code) = Laptop::open_window();
    let wrong = if code == "999999" { "999998" } else { "999999" };
    let phone = Keypair::generate().unwrap();
    let _ = pair(&mut laptop, &phone, wrong);
    // Reuse the same (now used) window on a fresh connection.
    let window = laptop.conn.take_window().unwrap();
    laptop.conn = Connection::for_pairing(laptop.key.clone(), window, laptop.now);
    assert_eq!(pair(&mut laptop, &phone, &code), (None, None));
}

/// CTL-AUTH-001: the window closes after 2 minutes.
#[test]
fn expired_window_is_refused() {
    let (mut laptop, code) = Laptop::open_window();
    laptop.now += WINDOW;
    let window = laptop.conn.take_window().unwrap();
    laptop.conn = Connection::for_pairing(laptop.key.clone(), window, laptop.now);
    let phone = Keypair::generate().unwrap();
    assert_eq!(pair(&mut laptop, &phone, &code), (None, None));
}

/// CTL-AUTH-001: pairing is impossible on a normal connection (no window open).
#[test]
fn no_window_means_no_pairing() {
    let key = Keypair::generate().unwrap();
    let now = Instant::now();
    let mut conn = Connection::new(key, None, now);
    let (_, first) = PhonePairing::start("123456", Keypair::generate().unwrap()).unwrap();
    let r = conn.on_frame(&first, now, &Policy::default(), &mut HandshakeGuard::default(), &mut Noop, &mut Log::default());
    assert_eq!(r, Err(CloseReason::HandshakeFailed));
    assert!(conn.take_paired().is_none());
}

/// A pairing connection accepts nothing but pairing.
#[test]
fn pairing_connection_refuses_sessions() {
    let (mut laptop, _) = Laptop::open_window();
    let phone = Keypair::generate().unwrap();
    let (_, first) = InitiatorHandshake::start(&phone, laptop.key.public()).unwrap();
    assert_eq!(laptop.feed(&first), Err(CloseReason::HandshakeFailed));
}

/// THR-002 / THR-018: someone in the middle who does not know the code runs their own SPAKE2 with
/// each side. Neither side completes, and nothing is pinned.
#[test]
fn man_in_the_middle_without_code_fails_on_both_sides() {
    let (mut laptop, code) = Laptop::open_window();
    let guess = if code == "424242" { "424243" } else { "424242" };
    let phone_key = Keypair::generate().unwrap();
    let attacker_key = Keypair::generate().unwrap();

    // Attacker -> laptop, posing as a phone with a guessed code.
    assert_eq!(pair(&mut laptop, &attacker_key, guess), (None, None));

    // Attacker -> phone, posing as the laptop with the same guess (its own pairing window).
    let mut fake_window = PairingWindow::open(laptop.now).unwrap();
    let (mut phone, first) = PhonePairing::start(&code, phone_key).unwrap();
    let (mut fake, b) = LaptopPairing::start(&mut fake_window, &first[1..], laptop.now).unwrap();
    // The fake laptop used its own random code, not the real one, so the shared keys differ.
    let (m1, _) = phone.step(&b).unwrap();
    let LaptopStep::Send(m2) = fake.step(&attacker_key, &m1.unwrap()).unwrap() else { panic!() };
    let (m3, _) = phone.step(&m2).unwrap();
    assert!(fake.step(&attacker_key, &m3.unwrap()).is_err(), "attacker cannot finish without the code");
}

/// THR-002: a relay that swaps in its own SPAKE2 and Noise messages is rejected at the first Noise
/// message, because the SPAKE2 messages are bound in the Noise prologue.
#[test]
fn relay_that_swaps_messages_fails_early() {
    let (mut laptop, code) = Laptop::open_window();
    let (mut phone, first) = PhonePairing::start(&code, Keypair::generate().unwrap()).unwrap();
    let b = laptop.feed(&first).unwrap().remove(0);
    let _ = phone.step(&b).unwrap();
    let mut w = PairingWindow::open(laptop.now).unwrap();
    let (mut atk_phone, atk_first) = PhonePairing::start(w.code(), Keypair::generate().unwrap()).unwrap();
    let (_, atk_b) = LaptopPairing::start(&mut w, &atk_first[1..], laptop.now).unwrap();
    let (atk_m1, _) = atk_phone.step(&atk_b).unwrap();
    assert_eq!(laptop.feed(&atk_m1.unwrap()), Err(CloseReason::HandshakeFailed));
    assert!(laptop.conn.take_paired().is_none());
}

/// THR-002: a relay that forwards the real SPAKE2 messages (so it knows the prologue) but has to
/// guess the shared key cannot finish the Noise handshake with the laptop.
#[test]
fn relay_with_real_spake_messages_but_guessed_key_fails() {
    let (mut laptop, code) = Laptop::open_window();
    let (_, first) = PhonePairing::start(&code, Keypair::generate().unwrap()).unwrap();
    let b = laptop.feed(&first).unwrap().remove(0);
    let attacker = Keypair::generate().unwrap();
    let mut prologue = b"btremote/1 pair".to_vec();
    prologue.extend_from_slice(&first[1..]);
    prologue.extend_from_slice(&b);
    let guessed_psk = [7u8; 32];
    let mut hs = snow::Builder::new("Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
        .local_private_key(attacker.private_bytes())
        .unwrap()
        .psk(3, &guessed_psk)
        .unwrap()
        .prologue(&prologue)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = hs.write_message(&[], &mut buf).unwrap();
    let m2 = laptop.feed(&buf[..n]).unwrap().remove(0);
    hs.read_message(&m2, &mut buf).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    assert_eq!(laptop.feed(&buf[..n]), Err(CloseReason::HandshakeFailed));
    assert!(laptop.conn.take_paired().is_none());
}

/// A tampered SPAKE2 reply makes the phone fail rather than pin anything.
#[test]
fn tampered_reply_fails_on_phone() {
    let (mut laptop, code) = Laptop::open_window();
    let (mut phone, first) = PhonePairing::start(&code, Keypair::generate().unwrap()).unwrap();
    let mut b = laptop.feed(&first).unwrap().remove(0);
    b[5] ^= 1;
    match phone.step(&b) {
        Err(_) => {}
        Ok((Some(m1), _)) => {
            let m2 = laptop.feed(&m1).unwrap().remove(0);
            let (m3, _) = phone.step(&m2).unwrap();
            assert!(laptop.feed(&m3.unwrap()).is_err());
        }
        Ok(_) => panic!("unexpected"),
    }
    assert!(laptop.conn.take_paired().is_none());
}

/// CTL-AUTH-001: failed pairings count toward the 5-in-a-minute lockout.
#[test]
fn failed_pairings_count_toward_lockout() {
    let key = Keypair::generate().unwrap();
    let now = Instant::now();
    let mut guard = HandshakeGuard::default();
    let mut log = Log::default();
    for _ in 0..5 {
        let w = PairingWindow::open(now).unwrap();
        let wrong = if w.code() == "111111" { "111112" } else { "111111" };
        let mut conn = Connection::for_pairing(key.clone(), w, now);
        let (_, first) = PhonePairing::start(wrong, Keypair::generate().unwrap()).unwrap();
        let mut msg = first;
        let mut p = None;
        // Drive until failure.
        loop {
            match conn.on_frame(&msg, now, &Policy::default(), &mut guard, &mut Noop, &mut log) {
                Err(_) => break,
                Ok(r) => {
                    let ph = p.get_or_insert_with(|| PhonePairing::start(wrong, Keypair::generate().unwrap()).unwrap().0);
                    match ph.step(&r[0]) {
                        Ok((Some(next), _)) => msg = next,
                        _ => break,
                    }
                }
            }
        }
    }
    assert!(log.0.contains(&AuditEvent::LockoutStarted));
    assert!(guard.is_locked(now));
}

/// CTL-API-001: a pairing exchange that stalls is dropped after 15 seconds.
#[test]
fn stalled_pairing_times_out() {
    let (mut laptop, code) = Laptop::open_window();
    let (_, first) = PhonePairing::start(&code, Keypair::generate().unwrap()).unwrap();
    laptop.feed(&first).unwrap();
    laptop.now += PAIRING_EXCHANGE_TIMEOUT;
    assert_eq!(laptop.conn.on_tick(laptop.now, &mut laptop.log), Err(CloseReason::HandshakeTimeout));
    assert!(laptop.conn.take_paired().is_none());
}

/// The pairing code never appears in the audit log.
#[test]
fn audit_events_carry_no_code() {
    let (mut laptop, code) = Laptop::open_window();
    let _ = pair(&mut laptop, &Keypair::generate().unwrap(), &code);
    let text = format!("{:?}", laptop.log.0);
    assert!(!text.contains(&code));
}
