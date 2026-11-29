//! Development stand-in for the phone app. Holds its own key in a 0600 dev file, connects to a
//! companion on 127.0.0.1 over the same Noise KK session the phone will use, sends commands and
//! prints the results. Not shipped anywhere.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use btremote_core::frame::{self, FrameReader};
use btremote_core::pairing::PhonePairing;
use btremote_core::proto::{Body, Command, HOLD_CONFIRMED};
use btremote_core::session::{InitiatorHandshake, Keypair, PublicKey, Session};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME not set")?;
    let d = PathBuf::from(home).join("Library/Application Support/BluetoothRemote-devclient");
    fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(d)
}

fn key_path() -> Result<PathBuf, String> {
    Ok(dir()?.join("client.key"))
}

fn save_laptop(k: &PublicKey) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir()?.join("laptop.pub"))
        .map_err(|e| e.to_string())?;
    f.write_all(k).map_err(|e| e.to_string())
}

fn load_laptop() -> Result<PublicKey, String> {
    let b = fs::read(dir()?.join("laptop.pub")).map_err(|_| "not paired: run `btremote-devclient pair <code>` first")?;
    b.as_slice().try_into().map_err(|_| "bad laptop.pub".to_string())
}

fn load_or_create() -> Result<Keypair, String> {
    let p = key_path()?;
    if let Ok(b) = fs::read(&p) {
        if b.len() == 64 {
            return Keypair::from_bytes(&b[..32], &b[32..]).map_err(|_| "bad key file".to_string());
        }
        return Err("bad key file".into());
    }
    let kp = Keypair::generate().map_err(|_| "keygen failed")?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).map_err(|e| e.to_string())?;
    f.write_all(kp.private_bytes()).and_then(|()| f.write_all(kp.public())).map_err(|e| e.to_string())?;
    Ok(kp)
}

fn by_name(name: &str) -> Option<Command> {
    Command::ALL.into_iter().find(|c| c.name() == name)
}

struct Link {
    s: TcpStream,
    r: FrameReader,
    session: Session,
}

impl Link {
    fn read_frame(s: &mut TcpStream, r: &mut FrameReader) -> Result<Vec<u8>, String> {
        let mut buf = [0u8; 4096];
        loop {
            if let Some(f) = r.next_frame().map_err(|e| format!("{e:?}"))? {
                return Ok(f);
            }
            let n = s.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("laptop closed the connection".into());
            }
            r.push(&buf[..n]);
        }
    }

    fn pair(addr: &str, me: Keypair, code: &str) -> Result<PublicKey, String> {
        let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
        let (mut p, first) = PhonePairing::start(code, me).map_err(|e| format!("{e:?}"))?;
        s.write_all(&frame::encode(&first)).map_err(|e| e.to_string())?;
        let mut r = FrameReader::new();
        loop {
            let incoming = Self::read_frame(&mut s, &mut r).map_err(|_| "pairing failed (wrong code, or the window is closed)".to_string())?;
            let (next, pinned) = p.step(&incoming).map_err(|_| "pairing failed (wrong code?)".to_string())?;
            if let Some(m) = next {
                s.write_all(&frame::encode(&m)).map_err(|e| e.to_string())?;
            }
            if let Some(k) = pinned {
                return Ok(k);
            }
        }
    }

    fn connect(addr: &str, me: &Keypair, laptop: &PublicKey) -> Result<Link, String> {
        let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
        let (hs, first) = InitiatorHandshake::start(me, laptop).map_err(|e| format!("{e:?}"))?;
        s.write_all(&frame::encode(&first)).map_err(|e| e.to_string())?;
        let mut r = FrameReader::new();
        let reply = Self::read_frame(&mut s, &mut r).map_err(|e| format!("handshake refused: {e}"))?;
        let session = hs.finish(&reply).map_err(|e| format!("laptop key did not match: {e:?}"))?;
        Ok(Link { s, r, session })
    }

    fn send(&mut self, body: Body) -> Result<Body, String> {
        let (_, f) = self.session.seal(body).map_err(|e| format!("{e:?}"))?;
        self.s.write_all(&frame::encode(&f)).map_err(|e| e.to_string())?;
        let reply = Self::read_frame(&mut self.s, &mut self.r)?;
        self.session.open(&reply).map(|m| m.body).map_err(|e| format!("{e:?}"))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = (|| -> Result<(), String> {
        match args.first().map(String::as_str) {
            Some("pubkey") => {
                println!("{}", hex(load_or_create()?.public()));
                Ok(())
            }
            Some("pair") => {
                let code: String = args.get(1).ok_or("pair <6-digit code>")?.chars().filter(|c| !c.is_whitespace()).collect();
                let laptop = Link::pair("127.0.0.1:47800", load_or_create()?, &code)?;
                save_laptop(&laptop)?;
                println!("paired with laptop {}", &hex(&laptop)[..12]);
                Ok(())
            }
            Some("send") => {
                let laptop = load_laptop()?;
                let hold = args.iter().any(|a| a == "--hold");
                let me = load_or_create()?;
                let mut link = Link::connect("127.0.0.1:47800", &me, &laptop)?;
                println!("connected");
                for name in args.iter().skip(1).filter(|a| *a != "--hold") {
                    let code = match by_name(name) {
                        Some(c) => c.code(),
                        // Allow raw codes to test refusals: "raw:0x7f".
                        None => name
                            .strip_prefix("raw:0x")
                            .and_then(|h| u8::from_str_radix(h, 16).ok())
                            .ok_or(format!("unknown command {name}"))?,
                    };
                    let cmd = Command::from_code(code);
                    let arg = if hold && cmd.is_some_and(Command::needs_hold) { HOLD_CONFIRMED } else { 0 };
                    let reply = link.send(Body::Command { code, arg })?;
                    match reply {
                        Body::Response { status, .. } => println!("{name}: {}", status.name()),
                        Body::Status { report, .. } => println!(
                            "{name}: battery {} charging {}",
                            if report.battery_percent == 255 { "unknown".to_string() } else { format!("{}%", report.battery_percent) },
                            report.charging
                        ),
                        other => println!("{name}: unexpected {other:?}"),
                    }
                }
                Ok(())
            }
            _ => Err("usage: btremote-devclient pubkey | pair <code> | send <command>... [--hold]\ncommands: ".to_string()
                + &Command::ALL.iter().map(|c| c.name()).collect::<Vec<_>>().join(" ")),
        }
    })();
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
