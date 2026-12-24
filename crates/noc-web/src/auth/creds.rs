//! Admin credentials (`auth.json`, mode 0600): argon2id hash of the password and of the
//! optional 6-digit PIN, plus the one-time setup code used before the first password exists.
use crate::files;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use serde::{Deserialize, Serialize};
use std::path::Path;
use subtle::ConstantTimeEq;

pub const MIN_PASSWORD: usize = 10;
const MAX_PASSWORD: usize = 256;
pub const PIN_LEN: usize = 6;
pub const SETUP_CODE_LEN: usize = 6;
/// Setup code alphabet: no 0/O, 1/I/L.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Creds {
    pub password_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_hash: Option<String>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// argon2id (default parameters, random 16-byte salt) in PHC string form.
pub fn hash(secret: &str) -> anyhow::Result<String> {
    let salt = SaltString::encode_b64(&files::random_bytes(16)?)
        .map_err(|e| anyhow::anyhow!("salt: {e}"))?;
    Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))
}

/// Check `secret` against a PHC hash (its own parameters are used). Malformed hashes never match.
pub fn verify(secret: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| {
        Argon2::default()
            .verify_password(secret.as_bytes(), &h)
            .is_ok()
    })
}

/// Password rule: 10-256 characters and not one of `forbidden` (the setup code, the old login key).
pub fn password_ok(pw: &str, forbidden: &[&str]) -> bool {
    let n = pw.chars().count();
    (MIN_PASSWORD..=MAX_PASSWORD).contains(&n)
        && !forbidden
            .iter()
            .any(|f| !f.is_empty() && pw.trim().eq_ignore_ascii_case(f.trim()))
}

/// Exactly six ASCII digits.
pub fn pin_ok(pin: &str) -> bool {
    pin.len() == PIN_LEN && pin.bytes().all(|b| b.is_ascii_digit())
}

/// A new setup code: `SETUP_CODE_LEN` characters from the unambiguous alphabet.
pub fn new_setup_code() -> std::io::Result<String> {
    let mut out = String::with_capacity(SETUP_CODE_LEN);
    // Rejection sampling keeps the distribution uniform (248 = 8 * 31).
    let limit = (256 / CODE_ALPHABET.len() * CODE_ALPHABET.len()) as u8;
    while out.len() < SETUP_CODE_LEN {
        for b in files::random_bytes(16)? {
            if b < limit && out.len() < SETUP_CODE_LEN {
                out.push(CODE_ALPHABET[b as usize % CODE_ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

/// How a typed setup code is compared: upper case, without spaces and dashes.
pub fn normalize_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// A well-formed setup code (what the setup-code file must contain).
pub fn valid_code(s: &str) -> bool {
    s.len() == SETUP_CODE_LEN && s.bytes().all(|b| CODE_ALPHABET.contains(&b))
}

/// Constant-time string equality.
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn load(path: &Path) -> anyhow::Result<Option<Creds>> {
    match files::read_optional(path)? {
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display())),
        None => Ok(None),
    }
}

pub fn save(path: &Path, c: &Creds) -> anyhow::Result<()> {
    let body = serde_json::to_vec_pretty(c)?;
    files::write_private(path, &body)
        .map_err(|e| anyhow::anyhow!("write {}: {}", path.display(), e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_hash_and_verify() {
        let h = hash("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$"), "{h}");
        assert!(!h.contains("correct horse"));
        assert!(verify("correct horse battery", &h));
        assert!(!verify("correct horse batterY", &h));
        assert!(!verify("correct horse battery", "not-a-phc-string"));
        assert_ne!(h, hash("correct horse battery").unwrap(), "salted");
    }

    #[test]
    fn password_rule() {
        assert!(password_ok("ten chars!", &[]));
        assert!(!password_ok("nine char", &[]));
        assert!(password_ok("éééééééééé", &[]), "counts characters");
        assert!(!password_ok(&"x".repeat(257), &[]));
        assert!(!password_ok("ABCDEFGHJK", &["abcdefghjk"]));
        assert!(password_ok("ABCDEFGHJK", &[""]));
    }

    #[test]
    fn pin_rule() {
        assert!(pin_ok("012345"));
        for bad in ["", "12345", "1234567", "12a456", "١٢٣٤٥٦"] {
            assert!(!pin_ok(bad), "{bad}");
        }
    }

    #[test]
    fn setup_codes() {
        for _ in 0..50 {
            let c = new_setup_code().unwrap();
            assert!(valid_code(&c), "{c}");
            assert!(!c.contains(['0', 'O', '1', 'I', 'L']));
        }
        assert_eq!(normalize_code(" ab3-xyz "), "AB3XYZ");
        assert!(!valid_code("AB0XYZ") && !valid_code("ABC"));
    }

    #[test]
    fn creds_roundtrip_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("auth.json");
        assert!(load(&p).unwrap().is_none());
        let c = Creds {
            password_hash: "$argon2id$x".into(),
            pin_hash: None,
            created_ms: 1,
            updated_ms: 2,
        };
        save(&p, &c).unwrap();
        assert_eq!(load(&p).unwrap().unwrap().updated_ms, 2);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&p, "{").unwrap();
        assert!(load(&p).is_err());
    }
}
