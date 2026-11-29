//! Where the laptop's own key and the pinned phone key live (CTL-SEC-001).
//!
//! Release builds: the macOS login Keychain (service `dev.princecaleb.btremote`).
//! Dev builds (`--features dev`): a separate store in a 0700 folder with 0600 files, so a dev build
//! never touches the release keys and rebuilding does not trigger Keychain access prompts
//! (CTL-CFG-002). The private key is never printed or logged.

use btremote_core::session::{Keypair, PublicKey};

#[derive(Debug)]
pub enum KeyError {
    Io(String),
    Corrupt,
    Crypto,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Io(e) => write!(f, "key store error: {e}"),
            KeyError::Corrupt => write!(f, "key store holds an invalid key; unpair and pair again"),
            KeyError::Crypto => write!(f, "could not generate a key"),
        }
    }
}

const LAPTOP: &str = "laptop-static";
const PINNED: &str = "pinned-phone";

pub fn load_or_create_laptop_key() -> Result<Keypair, KeyError> {
    if let Some(bytes) = store::get(LAPTOP)? {
        if bytes.len() != 64 {
            return Err(KeyError::Corrupt);
        }
        return Keypair::from_bytes(&bytes[..32], &bytes[32..]).map_err(|_| KeyError::Corrupt);
    }
    let kp = Keypair::generate().map_err(|_| KeyError::Crypto)?;
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(kp.private_bytes());
    bytes.extend_from_slice(kp.public());
    store::set(LAPTOP, &bytes)?;
    bytes.fill(0);
    Ok(kp)
}

pub fn pinned_phone() -> Result<Option<PublicKey>, KeyError> {
    match store::get(PINNED)? {
        None => Ok(None),
        Some(b) => b.as_slice().try_into().map(Some).map_err(|_| KeyError::Corrupt),
    }
}

#[cfg_attr(not(feature = "dev"), allow(dead_code))]
pub fn set_pinned_phone(key: &PublicKey) -> Result<(), KeyError> {
    store::set(PINNED, key)
}

pub fn unpair() -> Result<(), KeyError> {
    store::delete(PINNED)
}

#[cfg(feature = "dev")]
mod store {
    use super::KeyError;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;

    fn dir() -> Result<PathBuf, KeyError> {
        let home = std::env::var_os("HOME").ok_or_else(|| KeyError::Io("HOME not set".into()))?;
        let d = PathBuf::from(home).join("Library/Application Support/BluetoothRemote-dev");
        fs::create_dir_all(&d).map_err(|e| KeyError::Io(e.to_string()))?;
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).map_err(|e| KeyError::Io(e.to_string()))?;
        Ok(d)
    }

    pub fn get(name: &str) -> Result<Option<Vec<u8>>, KeyError> {
        let p = dir()?.join(name);
        match fs::metadata(&p) {
            Err(_) => Ok(None),
            Ok(m) => {
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(KeyError::Io(format!("{} is readable by other users; refusing to use it", p.display())));
                }
                fs::read(&p).map(Some).map_err(|e| KeyError::Io(e.to_string()))
            }
        }
    }

    pub fn set(name: &str, bytes: &[u8]) -> Result<(), KeyError> {
        let p = dir()?.join(name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| KeyError::Io(e.to_string()))?;
        f.write_all(bytes).map_err(|e| KeyError::Io(e.to_string()))
    }

    pub fn delete(name: &str) -> Result<(), KeyError> {
        let p = dir()?.join(name);
        match fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyError::Io(e.to_string())),
        }
    }
}

#[cfg(not(feature = "dev"))]
mod store {
    use super::KeyError;
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    const SERVICE: &str = "dev.princecaleb.btremote";
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound

    pub fn get(name: &str) -> Result<Option<Vec<u8>>, KeyError> {
        match get_generic_password(SERVICE, name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(KeyError::Io(e.to_string())),
        }
    }

    pub fn set(name: &str, bytes: &[u8]) -> Result<(), KeyError> {
        set_generic_password(SERVICE, name, bytes).map_err(|e| KeyError::Io(e.to_string()))
    }

    pub fn delete(name: &str) -> Result<(), KeyError> {
        match delete_generic_password(SERVICE, name) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(KeyError::Io(e.to_string())),
        }
    }
}
