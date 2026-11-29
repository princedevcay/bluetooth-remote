//! Length-prefixed framing for stream links (Wi-Fi TCP, and BLE writes reassembled into a stream).
//! `[len u16 BE][len bytes]`, with `1 <= len <= MAX_FRAME`. Oversized lengths are rejected before
//! any body bytes are buffered (CTL-INP-001, CTL-API-001).

use crate::proto::MAX_FRAME;

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    TooLarge,
    Empty,
}

pub fn encode(payload: &[u8]) -> Vec<u8> {
    assert!(!payload.is_empty() && payload.len() <= MAX_FRAME, "frame size out of range");
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Default)]
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Returns the next complete frame, `Ok(None)` if more bytes are needed, or an error that
    /// must close the connection.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if len == 0 {
            return Err(FrameError::Empty);
        }
        if len > MAX_FRAME {
            return Err(FrameError::TooLarge);
        }
        if self.buf.len() < 2 + len {
            return Ok(None);
        }
        let frame = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_joins() {
        let mut r = FrameReader::new();
        let mut bytes = encode(b"abc");
        bytes.extend(encode(b"de"));
        r.push(&bytes[..3]);
        assert_eq!(r.next_frame(), Ok(None));
        r.push(&bytes[3..]);
        assert_eq!(r.next_frame(), Ok(Some(b"abc".to_vec())));
        assert_eq!(r.next_frame(), Ok(Some(b"de".to_vec())));
        assert_eq!(r.next_frame(), Ok(None));
    }

    #[test]
    fn rejects_oversized_before_body_arrives() {
        let mut r = FrameReader::new();
        r.push(&((MAX_FRAME as u16) + 1).to_be_bytes());
        assert_eq!(r.next_frame(), Err(FrameError::TooLarge));
    }
}
