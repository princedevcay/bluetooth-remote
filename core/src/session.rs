//! Encrypted, authenticated sessions between an already-paired phone and laptop (CTL-CRY-001,
//! CTL-SES-001). Uses the `snow` Noise implementation: `Noise_KK_25519_ChaChaPoly_BLAKE2s`.
//! Both sides know each other's pinned static key, so an unpaired device cannot finish the
//! handshake. Each connection uses fresh ephemeral keys (forward secrecy). Every message carries a
//! strictly increasing counter; anything repeated, reordered or tampered with is an error, and the
//! caller must close the session.
//!
//! Pairing (how the keys get pinned) is not in this module; see `docs/pairing-change.md`.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::proto::{Body, MAX_FRAME, Message, PROTOCOL_VERSION};

pub const NOISE_KK: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"btremote/1 session";
const TAG_LEN: usize = 16;

pub type PublicKey = [u8; 32];

/// First byte of the first frame on a connection: which exchange the phone is starting.
pub const MODE_SESSION: u8 = 0x01;
pub const MODE_PAIR: u8 = 0x02;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Keypair {
    private: [u8; 32],
    #[zeroize(skip)]
    public: PublicKey,
}

impl Keypair {
    pub fn generate() -> Result<Keypair, SessionError> {
        let params = NOISE_KK.parse().map_err(|_| SessionError::Crypto)?;
        let kp = snow::Builder::new(params).generate_keypair().map_err(|_| SessionError::Crypto)?;
        Keypair::from_bytes(&kp.private, &kp.public)
    }

    pub fn from_bytes(private: &[u8], public: &[u8]) -> Result<Keypair, SessionError> {
        let private: [u8; 32] = private.try_into().map_err(|_| SessionError::Crypto)?;
        let public: [u8; 32] = public.try_into().map_err(|_| SessionError::Crypto)?;
        Ok(Keypair { private, public })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Only for storing in the platform keystore (CTL-SEC-001). Never log or send this.
    pub fn private_bytes(&self) -> &[u8; 32] {
        &self.private
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SessionError {
    /// Handshake failed: wrong or unknown key, or a tampered message.
    Handshake,
    /// A transport message failed authentication (tampered, replayed at the Noise layer, or wrong key).
    Tampered,
    /// The plaintext did not match the schema.
    Schema,
    /// The counter was not exactly one more than the last one.
    Replay,
    TooLarge,
    Crypto,
}

fn builder<'a>(local: &'a Keypair, remote: &'a PublicKey) -> Result<snow::Builder<'a>, SessionError> {
    let params = NOISE_KK.parse().map_err(|_| SessionError::Crypto)?;
    snow::Builder::new(params)
        .local_private_key(&local.private)
        .and_then(|b| b.remote_public_key(remote))
        .and_then(|b| b.prologue(PROLOGUE))
        .map_err(|_| SessionError::Crypto)
}

/// Phone side, step 1: create the first handshake message.
pub struct InitiatorHandshake {
    hs: snow::HandshakeState,
}

impl InitiatorHandshake {
    pub fn start(local: &Keypair, laptop: &PublicKey) -> Result<(InitiatorHandshake, Vec<u8>), SessionError> {
        let mut hs = builder(local, laptop)?.build_initiator().map_err(|_| SessionError::Crypto)?;
        let mut buf = vec![0u8; 256];
        let n = hs.write_message(&[PROTOCOL_VERSION], &mut buf).map_err(|_| SessionError::Handshake)?;
        buf.truncate(n);
        buf.insert(0, MODE_SESSION);
        Ok((InitiatorHandshake { hs }, buf))
    }

    /// Phone side, step 2: read the laptop's reply and switch to transport mode.
    pub fn finish(mut self, reply: &[u8]) -> Result<Session, SessionError> {
        if reply.len() > 256 {
            return Err(SessionError::Handshake);
        }
        let mut buf = vec![0u8; 256];
        let n = self.hs.read_message(reply, &mut buf).map_err(|_| SessionError::Handshake)?;
        if buf[..n] != [PROTOCOL_VERSION] {
            return Err(SessionError::Handshake);
        }
        Session::from_handshake(self.hs)
    }
}

/// Laptop side: read the phone's first message (fails unless it comes from the pinned phone key)
/// and produce the reply.
pub fn respond(local: &Keypair, pinned_phone: &PublicKey, first: &[u8]) -> Result<(Session, Vec<u8>), SessionError> {
    let Some((&MODE_SESSION, first)) = first.split_first() else {
        return Err(SessionError::Handshake);
    };
    if first.len() > 256 {
        return Err(SessionError::Handshake);
    }
    let mut hs = builder(local, pinned_phone)?.build_responder().map_err(|_| SessionError::Crypto)?;
    let mut buf = vec![0u8; 256];
    let n = hs.read_message(first, &mut buf).map_err(|_| SessionError::Handshake)?;
    if buf[..n] != [PROTOCOL_VERSION] {
        return Err(SessionError::Handshake);
    }
    let mut reply = vec![0u8; 256];
    let n = hs.write_message(&[PROTOCOL_VERSION], &mut reply).map_err(|_| SessionError::Handshake)?;
    reply.truncate(n);
    Ok((Session::from_handshake(hs)?, reply))
}

pub struct Session {
    transport: snow::TransportState,
    sent: u64,
    received: u64,
}

impl Session {
    pub(crate) fn from_pairing(hs: snow::HandshakeState) -> Result<Session, SessionError> {
        Session::from_handshake(hs)
    }

    fn from_handshake(hs: snow::HandshakeState) -> Result<Session, SessionError> {
        let transport = hs.into_transport_mode().map_err(|_| SessionError::Handshake)?;
        Ok(Session { transport, sent: 0, received: 0 })
    }

    /// Encrypt a message body with the next counter.
    pub fn seal(&mut self, body: Body) -> Result<(u64, Vec<u8>), SessionError> {
        self.sent = self.sent.checked_add(1).ok_or(SessionError::Crypto)?;
        let plain = Message { counter: self.sent, body }.encode();
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let n = self.transport.write_message(&plain, &mut out).map_err(|_| SessionError::Crypto)?;
        out.truncate(n);
        Ok((self.sent, out))
    }

    /// Decrypt, check the schema and require the counter to be exactly the next one.
    pub fn open(&mut self, frame: &[u8]) -> Result<Message, SessionError> {
        if frame.len() > MAX_FRAME {
            return Err(SessionError::TooLarge);
        }
        if frame.len() < TAG_LEN {
            return Err(SessionError::Tampered);
        }
        let mut plain = vec![0u8; frame.len()];
        let n = self.transport.read_message(frame, &mut plain).map_err(|_| SessionError::Tampered)?;
        let msg = Message::decode(&plain[..n]).map_err(|_| SessionError::Schema)?;
        let expected = self.received.checked_add(1).ok_or(SessionError::Replay)?;
        if msg.counter != expected {
            return Err(SessionError::Replay);
        }
        self.received = expected;
        Ok(msg)
    }
}
