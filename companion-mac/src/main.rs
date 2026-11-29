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
use btremote_core::pairing::{PairingWindow, WINDOW};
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

fn usage() -> ExitCode {
    eprintln!(
        "usage: btremote-companion <command>\n\n\
         commands:\n  \
         pair [--port N]    open a 2-minute pairing window and show the 6-digit code\n  \
         run [--port N]     listen on 127.0.0.1 and accept commands from the paired phone\n  \
         pubkey             print this laptop's public key\n  \
         permission         show whether macOS allows posting input events\n  \
         request-permission ask macOS for that permission (opens System Settings)\n  \
         unpair             forget the paired phone"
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
    let port = match args.get(1).map(String::as_str) {
        Some("--port") => match args.get(2).and_then(|p| p.parse().ok()) {
            Some(p) => p,
            None => return usage(),
        },
        None => DEFAULT_PORT,
        _ => return usage(),
    };
    let result = match args.first().map(String::as_str) {
        Some("run") => run(port),
        Some("pair") => pair(port),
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
        return Err("No phone is paired yet. Run `btremote-companion pair` first.".into());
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

/// Opens a pairing window (CTL-AUTH-001): shows a fresh 6-digit code, accepts one pairing attempt
/// within 2 minutes on 127.0.0.1, and pins the phone key only if the exchange succeeds.
fn pair(port: u16) -> Result<(), String> {
    let laptop = keys::load_or_create_laptop_key().map_err(|e| e.to_string())?;
    let mut audit = FileAudit::open().map_err(|e| format!("cannot open audit log: {e}"))?;
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("cannot listen on port {port}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let opened = Instant::now();
    let window = PairingWindow::open(opened).map_err(|_| "could not generate a pairing code".to_string())?;
    // The code is shown on screen only; it is never written to the audit log.
    let code = window.code().to_string();
    println!("\n  Pairing code:  {}  {}\n", &code[..3], &code[3..]);
    println!("  Type it on your phone within {} minutes. One attempt only.\n", WINDOW.as_secs() / 60);
    audit.note("pairing_window_opened minutes=2");
    let mut guard = HandshakeGuard::default();
    let policy = Policy::default();
    let mut window = Some(window);
    while opened.elapsed() < WINDOW {
        match listener.accept() {
            Ok((mut s, _)) => {
                let Some(w) = window.take() else { break };
                let mut conn = Connection::for_pairing(laptop.clone(), w, Instant::now());
                drive(&mut s, &mut conn, &policy, &mut guard, &mut audit);
                if let Some(phone) = conn.take_paired() {
                    if keys::pinned_phone().ok().flatten().is_some() {
                        audit.note("replacing_previous_phone");
                    }
                    keys::set_pinned_phone(&phone).map_err(|e| e.to_string())?;
                    println!("Paired. Start the remote with `btremote-companion run`.");
                    return Ok(());
                }
                window = conn.take_window().filter(|w| w.is_open(Instant::now()));
                if window.is_none() {
                    audit.note("pairing_window_closed reason=attempt_used");
                    return Err("Pairing failed. The window is closed; run `btremote-companion pair` to try again.".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
    audit.note("pairing_window_closed reason=expired");
    Err("Pairing window expired.".into())
}

fn serve(mut s: TcpStream, laptop: &Keypair, phone: &PublicKey, policy: &Policy, guard: &mut HandshakeGuard, audit: &mut FileAudit) {
    let mut conn = Connection::new(laptop.clone(), Some(*phone), Instant::now());
    drive(&mut s, &mut conn, policy, guard, audit);
}

/// Pumps one connection: reads frames, feeds the state machine, writes replies, enforces timeouts.
fn drive(s: &mut TcpStream, conn: &mut Connection, policy: &Policy, guard: &mut HandshakeGuard, audit: &mut FileAudit) {
    if s.set_nonblocking(false).is_err()
        || s.set_read_timeout(Some(Duration::from_secs(1))).is_err()
        || s.set_nodelay(true).is_err()
    {
        return;
    }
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
                    // Pairing ends with a confirmation and then the connection closes.
                    if conn.is_closed() {
                        return;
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
    fn hex_encodes() {
        assert_eq!(super::hex(&[0x0a, 0xff]), "0aff");
    }
}
