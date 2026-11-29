//! Pairing with a typed 6-digit code (CHG-001, CTL-AUTH-001, FLW-001).
//!
//! 1. The owner opens a pairing window on the laptop. It shows a random 6-digit code (2 minutes,
//!    one attempt).
//! 2. Phone -> laptop: SPAKE2 message A (RFC 9382, RustCrypto `spake2`), keyed by the typed code.
//!    Laptop -> phone: SPAKE2 message B. Both derive a 32-byte key; it only matches if the codes
//!    match, and each attempt lets an attacker test exactly one code (no offline guessing).
//! 3. That key is the PSK of a Noise `XXpsk3` handshake (via `snow`) that exchanges static keys.
//!    The SPAKE2 messages are bound in the Noise prologue.
//! 4. Laptop -> phone: an encrypted confirmation, proving the laptop derived the same key.
//!    Each side pins the other's static key only after its own check succeeds.
//!
//! No custom cryptography: SPAKE2 and Noise are used as their libraries provide them.

use std::time::{Duration, Instant};

use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::proto::Body;
use crate::session::{Keypair, PublicKey, Session, SessionError};

pub const NOISE_XXPSK3: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";
pub const WINDOW: Duration = Duration::from_secs(120);
pub const CODE_DIGITS: usize = 6;
const ID_PHONE: &[u8] = b"btremote-phone";
const ID_LAPTOP: &[u8] = b"btremote-laptop";
const PROLOGUE: &[u8] = b"btremote/1 pair";
const SPAKE_MSG_LEN: usize = 33;
const MAX_HS: usize = 256;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PairError {
    /// The typed code is not 6 digits.
    BadCode,
    /// Wrong code, tampering, or someone in the middle.
    Failed,
    Crypto,
}

/// A 6-digit code from the OS CSPRNG, uniform over 000000..=999999 (rejection sampling).
pub fn generate_code() -> Result<String, PairError> {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(|_| PairError::Crypto)?;
        let n = u32::from_be_bytes(b);
        // Largest multiple of 1_000_000 that fits in u32, to avoid modulo bias.
        if n < 4_294_000_000 {
            return Ok(format!("{:06}", n % 1_000_000));
        }
    }
}

fn check_code(code: &str) -> Result<Password, PairError> {
    if code.len() == CODE_DIGITS && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(Password::new(code.as_bytes()))
    } else {
        Err(PairError::BadCode)
    }
}

fn noise(local: &Keypair, psk: &[u8], prologue: &[u8], initiator: bool) -> Result<snow::HandshakeState, PairError> {
    let params = NOISE_XXPSK3.parse().map_err(|_| PairError::Crypto)?;
    let psk: Zeroizing<[u8; 32]> = Zeroizing::new(psk.try_into().map_err(|_| PairError::Crypto)?);
    let b = snow::Builder::new(params)
        .local_private_key(local.private_bytes())
        .and_then(|b| b.psk(3, &psk))
        .and_then(|b| b.prologue(prologue))
        .map_err(|_| PairError::Crypto)?;
    if initiator { b.build_initiator() } else { b.build_responder() }.map_err(|_| PairError::Crypto)
}

fn prologue(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut p = PROLOGUE.to_vec();
    p.extend_from_slice(a);
    p.extend_from_slice(b);
    p
}

fn remote_static(hs: &snow::HandshakeState) -> Result<PublicKey, PairError> {
    hs.get_remote_static().and_then(|k| k.try_into().ok()).ok_or(PairError::Failed)
}

fn write(hs: &mut snow::HandshakeState) -> Result<Vec<u8>, PairError> {
    let mut buf = vec![0u8; MAX_HS];
    let n = hs.write_message(&[], &mut buf).map_err(|_| PairError::Failed)?;
    buf.truncate(n);
    Ok(buf)
}

fn read(hs: &mut snow::HandshakeState, msg: &[u8]) -> Result<(), PairError> {
    if msg.len() > MAX_HS {
        return Err(PairError::Failed);
    }
    let mut buf = vec![0u8; MAX_HS];
    let n = hs.read_message(msg, &mut buf).map_err(|_| PairError::Failed)?;
    if n != 0 {
        return Err(PairError::Failed);
    }
    Ok(())
}

// ---------------------------------------------------------------- phone side

pub enum PhonePairing {
    AwaitSpake { spake: Box<Spake2<Ed25519Group>>, a: Vec<u8>, local: Keypair },
    AwaitNoise2 { hs: Box<snow::HandshakeState> },
    AwaitConfirm { session: Box<Session>, laptop: PublicKey },
    Done,
}

impl PhonePairing {
    /// Returns the state and SPAKE2 message A to send.
    pub fn start(code: &str, local: Keypair) -> Result<(PhonePairing, Vec<u8>), PairError> {
        let pw = check_code(code)?;
        let (spake, a) = Spake2::<Ed25519Group>::start_a(&pw, &Identity::new(ID_PHONE), &Identity::new(ID_LAPTOP));
        let mut first = vec![crate::session::MODE_PAIR];
        first.extend_from_slice(&a);
        Ok((PhonePairing::AwaitSpake { spake: Box::new(spake), a, local }, first))
    }

    /// Feed the laptop's next message; returns what to send next (if anything) and, at the end,
    /// the laptop's public key to pin.
    pub fn step(&mut self, incoming: &[u8]) -> Result<(Option<Vec<u8>>, Option<PublicKey>), PairError> {
        match std::mem::replace(self, PhonePairing::Done) {
            PhonePairing::AwaitSpake { spake, a, local } => {
                if incoming.len() != SPAKE_MSG_LEN {
                    return Err(PairError::Failed);
                }
                let key = Zeroizing::new(spake.finish(incoming).map_err(|_| PairError::Failed)?);
                let mut hs = noise(&local, &key, &prologue(&a, incoming), true)?;
                let m1 = write(&mut hs)?;
                *self = PhonePairing::AwaitNoise2 { hs: Box::new(hs) };
                Ok((Some(m1), None))
            }
            PhonePairing::AwaitNoise2 { mut hs } => {
                read(&mut hs, incoming)?;
                let laptop = remote_static(&hs)?;
                let m3 = write(&mut hs)?;
                let session = Session::from_pairing(*hs).map_err(|_| PairError::Failed)?;
                *self = PhonePairing::AwaitConfirm { session: Box::new(session), laptop };
                Ok((Some(m3), None))
            }
            PhonePairing::AwaitConfirm { mut session, laptop } => match session.open(incoming) {
                Ok(m) if m.body == Body::Pong => Ok((None, Some(laptop))),
                _ => Err(PairError::Failed),
            },
            PhonePairing::Done => Err(PairError::Failed),
        }
    }
}

// ---------------------------------------------------------------- laptop side

/// The pairing window the owner opened on the laptop. One attempt; closes on use or expiry.
pub struct PairingWindow {
    code: Zeroizing<String>,
    deadline: Instant,
    used: bool,
}

impl PairingWindow {
    pub fn open(now: Instant) -> Result<PairingWindow, PairError> {
        Ok(PairingWindow { code: Zeroizing::new(generate_code()?), deadline: now + WINDOW, used: false })
    }

    /// The code to show on the laptop screen. Never log it.
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn is_open(&self, now: Instant) -> bool {
        !self.used && now < self.deadline
    }

    /// Consumes the window's single attempt.
    fn take(&mut self, now: Instant) -> Option<Zeroizing<String>> {
        if !self.is_open(now) {
            return None;
        }
        self.used = true;
        Some(self.code.clone())
    }
}

pub enum LaptopPairing {
    AwaitNoise1 { key: Zeroizing<Vec<u8>>, prologue: Vec<u8> },
    AwaitNoise3 { hs: Box<snow::HandshakeState> },
    Done,
}

/// Result of a laptop pairing step.
pub enum LaptopStep {
    Send(Vec<u8>),
    /// Pin this phone key, send the confirmation, then close the connection.
    Paired { phone: PublicKey, confirm: Vec<u8> },
}

impl LaptopPairing {
    /// Handle SPAKE2 message A. Uses up the window's one attempt. Returns message B.
    pub fn start(window: &mut PairingWindow, a: &[u8], now: Instant) -> Result<(LaptopPairing, Vec<u8>), PairError> {
        let code = window.take(now).ok_or(PairError::Failed)?;
        if a.len() != SPAKE_MSG_LEN {
            return Err(PairError::Failed);
        }
        let pw = check_code(&code)?;
        let (spake, b) = Spake2::<Ed25519Group>::start_b(&pw, &Identity::new(ID_PHONE), &Identity::new(ID_LAPTOP));
        let key = Zeroizing::new(spake.finish(a).map_err(|_| PairError::Failed)?);
        Ok((LaptopPairing::AwaitNoise1 { key, prologue: prologue(a, &b) }, b))
    }

    pub fn step(&mut self, local: &Keypair, incoming: &[u8]) -> Result<LaptopStep, PairError> {
        match std::mem::replace(self, LaptopPairing::Done) {
            LaptopPairing::AwaitNoise1 { key, prologue } => {
                let mut hs = noise(local, &key, &prologue, false)?;
                read(&mut hs, incoming)?;
                let m2 = write(&mut hs)?;
                *self = LaptopPairing::AwaitNoise3 { hs: Box::new(hs) };
                Ok(LaptopStep::Send(m2))
            }
            LaptopPairing::AwaitNoise3 { mut hs } => {
                // Fails here if the phone used a different code: the PSK does not match.
                read(&mut hs, incoming)?;
                let phone = remote_static(&hs)?;
                let mut session = Session::from_pairing(*hs).map_err(|_| PairError::Failed)?;
                let (_, confirm) = session.seal(Body::Pong).map_err(|_| PairError::Failed)?;
                Ok(LaptopStep::Paired { phone, confirm })
            }
            LaptopPairing::Done => Err(PairError::Failed),
        }
    }
}

impl From<SessionError> for PairError {
    fn from(_: SessionError) -> Self {
        PairError::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits() {
        for _ in 0..1000 {
            let c = generate_code().unwrap_or_default();
            assert_eq!(c.len(), 6);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn rejects_malformed_codes() {
        let kp = Keypair::generate().expect("keygen");
        for bad in ["", "12345", "1234567", "12a456", "１２３４５６"] {
            assert!(matches!(PhonePairing::start(bad, kp.clone()), Err(PairError::BadCode)));
        }
    }
}
