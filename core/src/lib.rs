//! Bluetooth Remote shared core: wire format, Noise sessions, command allow-list and rate limits.
//! Transport- and OS-independent so the same code runs on the laptop companions and the phone.

pub mod frame;
pub mod pairing;
pub mod policy;
pub mod proto;
pub mod server;
pub mod session;
