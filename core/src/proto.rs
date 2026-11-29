//! Wire format for messages inside the encrypted session (CTL-INP-001).
//!
//! Every plaintext message is: `[version u8][type u8][counter u64 BE][body]`.
//! Bodies have a fixed length per type. Anything else is rejected; there is no
//! generic deserialization of untrusted data.

pub const PROTOCOL_VERSION: u8 = 1;

/// Largest encrypted frame accepted on any link (CTL-INP-001: 4 KB per command message).
pub const MAX_FRAME: usize = 4096;

/// Byte that a power command must carry to prove it came from the hold gesture (CTL-ERR-001).
pub const HOLD_CONFIRMED: u8 = 0xC0;

const HEADER_LEN: usize = 1 + 1 + 8;

/// Control groups. The owner turns groups on and off on the laptop only (CTL-AUTHZ-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    Media,
    Volume,
    Slides,
    Lock,
    Status,
    Pointer,
    Typing,
    Power,
    Apps,
    Files,
}

impl Group {
    pub const ALL: [Group; 10] = [
        Group::Media,
        Group::Volume,
        Group::Slides,
        Group::Lock,
        Group::Status,
        Group::Pointer,
        Group::Typing,
        Group::Power,
        Group::Apps,
        Group::Files,
    ];

    /// Groups that start switched off on a fresh install (CTL-AUTHZ-001, CTL-CFG-001).
    pub fn on_by_default(self) -> bool {
        matches!(
            self,
            Group::Media | Group::Volume | Group::Slides | Group::Lock | Group::Status
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            Group::Media => "media",
            Group::Volume => "volume",
            Group::Slides => "slides",
            Group::Lock => "lock",
            Group::Status => "status",
            Group::Pointer => "pointer",
            Group::Typing => "typing",
            Group::Power => "power",
            Group::Apps => "apps",
            Group::Files => "files",
        }
    }
}

/// The fixed command list. There is no shell, script or file-read command, by design.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    MediaPlayPause,
    MediaNext,
    MediaPrevious,
    VolumeUp,
    VolumeDown,
    VolumeMute,
    SlidesNext,
    SlidesPrevious,
    SlidesBlack,
    LockScreen,
    StatusGet,
    PowerSleep,
    PowerShutdown,
}

impl Command {
    pub const ALL: [Command; 13] = [
        Command::MediaPlayPause,
        Command::MediaNext,
        Command::MediaPrevious,
        Command::VolumeUp,
        Command::VolumeDown,
        Command::VolumeMute,
        Command::SlidesNext,
        Command::SlidesPrevious,
        Command::SlidesBlack,
        Command::LockScreen,
        Command::StatusGet,
        Command::PowerSleep,
        Command::PowerShutdown,
    ];

    pub fn code(self) -> u8 {
        match self {
            Command::MediaPlayPause => 0x10,
            Command::MediaNext => 0x11,
            Command::MediaPrevious => 0x12,
            Command::VolumeUp => 0x20,
            Command::VolumeDown => 0x21,
            Command::VolumeMute => 0x22,
            Command::SlidesNext => 0x30,
            Command::SlidesPrevious => 0x31,
            Command::SlidesBlack => 0x32,
            Command::LockScreen => 0x40,
            Command::StatusGet => 0x50,
            Command::PowerSleep => 0x60,
            Command::PowerShutdown => 0x61,
        }
    }

    pub fn from_code(code: u8) -> Option<Command> {
        Command::ALL.into_iter().find(|c| c.code() == code)
    }

    pub fn group(self) -> Group {
        match self {
            Command::MediaPlayPause | Command::MediaNext | Command::MediaPrevious => Group::Media,
            Command::VolumeUp | Command::VolumeDown | Command::VolumeMute => Group::Volume,
            Command::SlidesNext | Command::SlidesPrevious | Command::SlidesBlack => Group::Slides,
            Command::LockScreen => Group::Lock,
            Command::StatusGet => Group::Status,
            Command::PowerSleep | Command::PowerShutdown => Group::Power,
        }
    }

    pub fn needs_hold(self) -> bool {
        self.group() == Group::Power
    }

    /// Stable, content-free name for the audit log (CTL-LOG-001).
    pub fn name(self) -> &'static str {
        match self {
            Command::MediaPlayPause => "media.play_pause",
            Command::MediaNext => "media.next",
            Command::MediaPrevious => "media.previous",
            Command::VolumeUp => "volume.up",
            Command::VolumeDown => "volume.down",
            Command::VolumeMute => "volume.mute",
            Command::SlidesNext => "slides.next",
            Command::SlidesPrevious => "slides.previous",
            Command::SlidesBlack => "slides.black",
            Command::LockScreen => "lock.screen",
            Command::StatusGet => "status.get",
            Command::PowerSleep => "power.sleep",
            Command::PowerShutdown => "power.shutdown",
        }
    }
}

/// Result codes sent back to the phone. Short codes only, no internals (CTL-ERR-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    GroupOff = 1,
    NotAllowed = 2,
    RateLimited = 3,
    BadRequest = 4,
    PermissionMissing = 5,
    Failed = 6,
    Unsupported = 7,
}

impl Status {
    pub fn from_code(code: u8) -> Option<Status> {
        Some(match code {
            0 => Status::Ok,
            1 => Status::GroupOff,
            2 => Status::NotAllowed,
            3 => Status::RateLimited,
            4 => Status::BadRequest,
            5 => Status::PermissionMissing,
            6 => Status::Failed,
            7 => Status::Unsupported,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::GroupOff => "group_off",
            Status::NotAllowed => "not_allowed",
            Status::RateLimited => "rate_limited",
            Status::BadRequest => "bad_request",
            Status::PermissionMissing => "permission_missing",
            Status::Failed => "failed",
            Status::Unsupported => "unsupported",
        }
    }
}

/// Battery report for the System tab. `255` means unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusReport {
    pub battery_percent: u8,
    pub charging: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// `code` is kept raw so an unknown command can be refused and logged, not crash the parser.
    Command { code: u8, arg: u8 },
    Response { ack: u64, status: Status },
    Status { ack: u64, report: StatusReport },
    Ping,
    Pong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub counter: u64,
    pub body: Body,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Length,
    Version,
    UnknownType,
    BadField,
}

const T_COMMAND: u8 = 1;
const T_RESPONSE: u8 = 2;
const T_PING: u8 = 3;
const T_PONG: u8 = 4;
const T_STATUS: u8 = 5;

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + 10);
        out.push(PROTOCOL_VERSION);
        let kind = match self.body {
            Body::Command { .. } => T_COMMAND,
            Body::Response { .. } => T_RESPONSE,
            Body::Status { .. } => T_STATUS,
            Body::Ping => T_PING,
            Body::Pong => T_PONG,
        };
        out.push(kind);
        out.extend_from_slice(&self.counter.to_be_bytes());
        match self.body {
            Body::Command { code, arg } => {
                out.push(code);
                out.push(arg);
            }
            Body::Response { ack, status } => {
                out.extend_from_slice(&ack.to_be_bytes());
                out.push(status as u8);
            }
            Body::Status { ack, report } => {
                out.extend_from_slice(&ack.to_be_bytes());
                out.push(report.battery_percent);
                out.push(u8::from(report.charging));
            }
            Body::Ping | Body::Pong => {}
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Message, DecodeError> {
        if buf.len() < HEADER_LEN {
            return Err(DecodeError::Length);
        }
        if buf[0] != PROTOCOL_VERSION {
            return Err(DecodeError::Version);
        }
        let kind = buf[1];
        let counter = u64::from_be_bytes(read8(&buf[2..10]));
        let body = &buf[HEADER_LEN..];
        let body = match kind {
            T_COMMAND => {
                expect_len(body, 2)?;
                Body::Command { code: body[0], arg: body[1] }
            }
            T_RESPONSE => {
                expect_len(body, 9)?;
                let status = Status::from_code(body[8]).ok_or(DecodeError::BadField)?;
                Body::Response { ack: u64::from_be_bytes(read8(&body[0..8])), status }
            }
            T_STATUS => {
                expect_len(body, 10)?;
                let battery_percent = body[8];
                if battery_percent > 100 && battery_percent != 255 {
                    return Err(DecodeError::BadField);
                }
                let charging = match body[9] {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::BadField),
                };
                Body::Status {
                    ack: u64::from_be_bytes(read8(&body[0..8])),
                    report: StatusReport { battery_percent, charging },
                }
            }
            T_PING => {
                expect_len(body, 0)?;
                Body::Ping
            }
            T_PONG => {
                expect_len(body, 0)?;
                Body::Pong
            }
            _ => return Err(DecodeError::UnknownType),
        };
        Ok(Message { counter, body })
    }
}

fn expect_len(body: &[u8], len: usize) -> Result<(), DecodeError> {
    if body.len() == len { Ok(()) } else { Err(DecodeError::Length) }
}

fn read8(b: &[u8]) -> [u8; 8] {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_body() {
        let bodies = [
            Body::Command { code: 0x10, arg: 0 },
            Body::Response { ack: 7, status: Status::GroupOff },
            Body::Status { ack: 9, report: StatusReport { battery_percent: 81, charging: true } },
            Body::Ping,
            Body::Pong,
        ];
        for (i, body) in bodies.into_iter().enumerate() {
            let m = Message { counter: i as u64 + 1, body };
            assert_eq!(Message::decode(&m.encode()), Ok(m));
        }
    }

    #[test]
    fn rejects_trailing_bytes_and_bad_version() {
        let mut b = Message { counter: 1, body: Body::Ping }.encode();
        b.push(0);
        assert_eq!(Message::decode(&b), Err(DecodeError::Length));
        let mut b = Message { counter: 1, body: Body::Ping }.encode();
        b[0] = 2;
        assert_eq!(Message::decode(&b), Err(DecodeError::Version));
    }

    #[test]
    fn command_codes_are_unique() {
        for a in Command::ALL {
            assert_eq!(Command::from_code(a.code()), Some(a));
        }
    }
}
