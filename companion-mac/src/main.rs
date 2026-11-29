//! Bluetooth Remote companion for macOS (slice 1).
//!
//! This slice listens on the loopback interface only (127.0.0.1). Bluetooth LE and the Wi-Fi
//! listener on trusted networks come in later slices (CTL-CFG-001, DEC-004). The menu bar icon,
//! notifications and pairing are not built yet.

mod actions;
mod audit;
mod keys;

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use btremote_core::frame::{self, FrameReader};
use btremote_core::policy::{HandshakeGuard, Policy};
use btremote_core::proto::Group;
use btremote_core::server::Connection;
use btremote_core::session::{Keypair, PublicKey};

use crate::actions::MacActions;
use crate::audit::FileAudit;

pub const DEFAULT_PORT: u16 = 47800;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg_attr(not(feature = "dev"), allow(dead_code))]
fn parse_key(s: &str) -> Option<PublicKey> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: btremote-companion <command>\n\n\
         commands:\n  \
         run [--port N]     listen on 127.0.0.1 and accept commands from the paired phone\n  \
         pubkey             print this laptop's public key\n  \
         permission         show whether macOS allows posting input events\n  \
         request-permission ask macOS for that permission (opens System Settings)\n  \
         unpair             forget the paired phone\n{}",
        if cfg!(feature = "dev") { "  trust <hex>        DEV ONLY: pin a test client's public key by hand\n" } else { "" }
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    // CTL-CFG-001: never run with administrator rights.
    if libc_geteuid() == 0 {
        eprintln!("Refusing to run as root. Run Bluetooth Remote as your normal user.");
        return ExitCode::from(1);
    }
    if cfg!(feature = "dev") {
        println!("[DEV BUILD] separate key store, not a login item, loopback only");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => {
            let port = match args.get(1).map(String::as_str) {
                Some("--port") => match args.get(2).and_then(|p| p.parse().ok()) {
                    Some(p) => p,
                    None => return usage(),
                },
                None => DEFAULT_PORT,
                _ => return usage(),
            };
            run(port)
        }
        Some("pubkey") => keys::load_or_create_laptop_key().map(|k| println!("{}", hex(k.public()))).map_err(|e| e.to_string()),
        Some("permission") => {
            println!("post input events: {}", if MacActions::can_post_events() { "allowed" } else { "NOT allowed" });
            Ok(())
        }
        Some("request-permission") => {
            let ok = objc2_core_graphics::CGRequestPostEventAccess();
            println!("post input events: {}", if ok { "allowed" } else { "requested; allow it in System Settings > Privacy & Security > Accessibility" });
            Ok(())
        }
        Some("unpair") => keys::unpair().map(|()| println!("Paired phone forgotten.")).map_err(|e| e.to_string()),
        #[cfg(feature = "dev")]
        Some("trust") => match args.get(1).and_then(|s| parse_key(s)) {
            Some(k) => keys::set_pinned_phone(&k).map(|()| println!("DEV: pinned {}", hex(&k))).map_err(|e| e.to_string()),
            None => return usage(),
        },
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

#[allow(unsafe_code)]
fn libc_geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn run(port: u16) -> Result<(), String> {
    let laptop = keys::load_or_create_laptop_key().map_err(|e| e.to_string())?;
    let Some(phone) = keys::pinned_phone().map_err(|e| e.to_string())? else {
        return Err("No phone is paired yet. Pairing is not built in this slice.".into());
    };
    let mut audit = FileAudit::open().map_err(|e| format!("cannot open audit log: {e}"))?;
    // Loopback only in this slice (CTL-CFG-001).
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("cannot listen on port {port}: {e}"))?;
    audit.note(&format!("listening addr=127.0.0.1:{port} log={}", audit.path().display()));
    if !MacActions::can_post_events() {
        audit.note("warning permission_missing: allow input events with `btremote-companion request-permission`");
    }
    let policy = Policy::default();
    let enabled: Vec<&str> = Group::ALL.into_iter().filter(|g| policy.is_enabled(*g)).map(Group::name).collect();
    audit.note(&format!("groups_enabled {}", enabled.join(",")));
    let mut guard = HandshakeGuard::default();
    // One phone session at a time (CTL-API-001): connections are served one after another.
    for stream in listener.incoming() {
        match stream {
            Ok(s) => serve(s, &laptop, &phone, &policy, &mut guard, &mut audit),
            Err(e) => audit.note(&format!("accept_failed {}", e.kind())),
        }
    }
    Ok(())
}

fn serve(mut s: TcpStream, laptop: &Keypair, phone: &PublicKey, policy: &Policy, guard: &mut HandshakeGuard, audit: &mut FileAudit) {
    if s.set_read_timeout(Some(Duration::from_secs(1))).is_err() || s.set_nodelay(true).is_err() {
        return;
    }
    let mut conn = Connection::new(laptop.clone(), *phone, Instant::now());
    let mut reader = FrameReader::new();
    let mut actions = MacActions;
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => {
                if conn.is_open() {
                    audit.note("disconnected");
                }
                return;
            }
            Ok(n) => reader.push(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if conn.on_tick(Instant::now(), audit).is_err() {
                    return;
                }
                continue;
            }
            Err(_) => return,
        }
        loop {
            let f = match reader.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(_) => {
                    audit.note("closed reason=bad_frame");
                    return;
                }
            };
            match conn.on_frame(&f, Instant::now(), policy, guard, &mut actions, audit) {
                Ok(out) => {
                    for o in out {
                        if s.write_all(&frame::encode(&o)).is_err() {
                            return;
                        }
                    }
                }
                Err(_) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_keys() {
        let k = "ab".repeat(32);
        assert_eq!(super::parse_key(&k), Some([0xab; 32]));
        assert_eq!(super::parse_key("zz"), None);
    }
}
