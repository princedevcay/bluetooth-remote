//! Local audit log (CTL-LOG-001, CTL-DATA-001). One line per event: epoch seconds, UTC time,
//! event name and result. Never arguments, typed text or file contents. Kept 30 days.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use btremote_core::server::{Audit, AuditEvent};

const KEEP_SECS: u64 = 30 * 24 * 3600;

pub struct FileAudit {
    path: PathBuf,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// UTC `YYYY-MM-DDTHH:MM:SSZ` without pulling in a date crate (Howard Hinnant's civil-from-days).
pub fn iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

impl FileAudit {
    pub fn open() -> std::io::Result<FileAudit> {
        let home = std::env::var_os("HOME").ok_or_else(|| std::io::Error::other("HOME not set"))?;
        let dir = PathBuf::from(home).join("Library/Logs/BluetoothRemote");
        fs::create_dir_all(&dir)?;
        let name = if cfg!(feature = "dev") { "audit-dev.log" } else { "audit.log" };
        let a = FileAudit { path: dir.join(name) };
        a.prune()?;
        Ok(a)
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    fn prune(&self) -> std::io::Result<()> {
        let Ok(text) = fs::read_to_string(&self.path) else { return Ok(()) };
        let cutoff = now_secs().saturating_sub(KEEP_SECS);
        let kept: String = text
            .lines()
            .filter(|l| l.split(' ').next().and_then(|s| s.parse::<u64>().ok()).is_some_and(|t| t >= cutoff))
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(&self.path, kept)
    }

    fn write_line(&self, line: &str) {
        let t = now_secs();
        let res = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .and_then(|mut f| writeln!(f, "{t} {} {line}", iso(t)));
        if let Err(e) = res {
            eprintln!("audit log write failed: {e}");
        }
    }
}

pub fn describe(e: &AuditEvent) -> String {
    match e {
        AuditEvent::Connected => "connected".into(),
        AuditEvent::Closed(r) => format!("closed reason={}", r.name()),
        AuditEvent::HandshakeFailed => "handshake_failed".into(),
        AuditEvent::LockoutStarted => "lockout_started minutes=5".into(),
        AuditEvent::PairingFailed => "pairing_failed".into(),
        AuditEvent::Paired => "paired".into(),
        AuditEvent::Command { name, group, status } => {
            format!("command name={name} group={} result={}", group.name(), status.name())
        }
        AuditEvent::Refused { code, status } => format!("refused code=0x{code:02x} result={}", status.name()),
    }
}

impl Audit for FileAudit {
    fn record(&mut self, event: AuditEvent) {
        let line = describe(&event);
        println!("{line}");
        self.write_line(&line);
    }
}

impl FileAudit {
    pub fn note(&mut self, line: &str) {
        println!("{line}");
        self.write_line(line);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn iso_dates() {
        assert_eq!(super::iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::iso(1_795_931_186), "2026-11-29T05:46:26Z");
    }
}
