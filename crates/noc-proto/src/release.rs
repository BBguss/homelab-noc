//! Signature file of a released agent binary (`noc-<os>-<arch>.sig` next to the binary in the
//! hub's download folder). Plain text, one `key=value` per line in a fixed order:
//!
//! ```text
//! noc-release-v1
//! version=2.0.0-alpha.0
//! build=abc123def456
//! built=1798000000000
//! os=linux
//! arch=amd64
//! size=9000000
//! sha256=<64 hex>
//! key=<first 16 hex of the public key>
//! sig=<128 hex, ed25519 over every byte before this line>
//! ```
//!
//! Pure parsing only. The hub reads it to say which build it offers and does not check the
//! signature; the agent does, against a key pinned on its own disk.
const MAGIC: &str = "noc-release-v1";
/// A signature file is never larger than this.
pub const MAX_SIG_FILE: usize = 4096;
/// Refuse binaries larger than this (about four times today's size).
pub const MAX_BINARY: u64 = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Manifest {
    pub version: String,
    pub build: String,
    /// Commit time of `build`, unix ms.
    pub built: i64,
    pub os: String,
    pub arch: String,
    pub size: u64,
    /// Lower-case hex.
    pub sha256: String,
    /// Id of the signing key.
    pub key: String,
}

/// `noc-<os>-<arch>` (without the `.exe` of the Windows binary).
pub fn sig_name(os: &str, arch: &str) -> String {
    format!("noc-{os}-{arch}.sig")
}

/// Download name of the binary itself.
pub fn binary_name(os: &str, arch: &str) -> String {
    let ext = if os == "windows" { ".exe" } else { "" };
    format!("noc-{os}-{arch}{ext}")
}

/// Version, build, os and arch values: short and free of separators and control characters.
pub fn valid_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Manifest {
    pub fn check(&self) -> Result<(), String> {
        for (k, v) in [
            ("version", &self.version),
            ("build", &self.build),
            ("os", &self.os),
            ("arch", &self.arch),
        ] {
            if !valid_word(v) {
                return Err(format!("bad {k}"));
            }
        }
        if self.built <= 0 {
            return Err("bad built".into());
        }
        if self.size == 0 || self.size > MAX_BINARY {
            return Err("bad size".into());
        }
        if !is_hex(&self.sha256, 64) {
            return Err("bad sha256".into());
        }
        if !is_hex(&self.key, 16) {
            return Err("bad key".into());
        }
        Ok(())
    }

    /// The exact bytes that are signed.
    pub fn signed_text(&self) -> String {
        format!(
            "{MAGIC}\nversion={}\nbuild={}\nbuilt={}\nos={}\narch={}\nsize={}\nsha256={}\nkey={}\n",
            self.version,
            self.build,
            self.built,
            self.os,
            self.arch,
            self.size,
            self.sha256,
            self.key
        )
    }

    pub fn render(&self, sig_hex: &str) -> String {
        format!("{}sig={sig_hex}\n", self.signed_text())
    }

    /// Parse a signature file into the manifest and the signature (hex). Strict: the text
    /// must be exactly what [`Manifest::render`] writes, so there is one reading of it.
    pub fn parse(text: &str) -> Result<(Manifest, String), String> {
        if text.len() > MAX_SIG_FILE {
            return Err("signature file too large".into());
        }
        let mut lines = text.split('\n');
        if lines.next() != Some(MAGIC) {
            return Err("not a noc-release-v1 signature file".into());
        }
        let mut next = |k: &str| -> Result<String, String> {
            lines
                .next()
                .and_then(|l| l.strip_prefix(k)?.strip_prefix('='))
                .map(String::from)
                .ok_or_else(|| format!("missing {k}"))
        };
        let m = Manifest {
            version: next("version")?,
            build: next("build")?,
            built: next("built")?.parse().map_err(|_| "bad built")?,
            os: next("os")?,
            arch: next("arch")?,
            size: next("size")?.parse().map_err(|_| "bad size")?,
            sha256: next("sha256")?,
            key: next("key")?,
        };
        let sig = next("sig")?;
        m.check()?;
        if !is_hex(&sig, 128) {
            return Err("bad sig".into());
        }
        if m.render(&sig) != text {
            return Err("unexpected content in the signature file".into());
        }
        Ok((m, sig))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Manifest {
        Manifest {
            version: "2.0.0-alpha.0".into(),
            build: "abc123def456".into(),
            built: 1_798_000_000_000,
            os: "linux".into(),
            arch: "amd64".into(),
            size: 10,
            sha256: "ab".repeat(32),
            key: "0123456789abcdef".into(),
        }
    }

    #[test]
    fn round_trip() {
        let sig = "0f".repeat(64);
        let t = m().render(&sig);
        assert_eq!(Manifest::parse(&t).unwrap(), (m(), sig));
    }

    #[test]
    fn only_the_canonical_text_parses() {
        let t = m().render(&"0f".repeat(64));
        let cases = [
            t.replace("noc-release-v1", "noc-release-v2"),
            t.replace("built=1798", "built=+1798"),
            t.replace("size=10", "size=010"),
            t.replace("os=linux", "os=li nux"),
            t.replace("os=linux\n", ""),
            t.replace("build=abc123def456", "build="),
            t.replace("sha256=ab", "sha256=AB"),
            t.replace("size=10", "size=99999999999"),
            t.replace('\n', "\r\n"),
            format!("{t}extra=1\n"),
            t.trim_end().to_string(),
            String::new(),
        ];
        for c in cases {
            assert!(Manifest::parse(&c).is_err(), "{c}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(sig_name("windows", "amd64"), "noc-windows-amd64.sig");
        assert_eq!(binary_name("windows", "amd64"), "noc-windows-amd64.exe");
        assert_eq!(binary_name("linux", "arm64"), "noc-linux-arm64");
    }
}
