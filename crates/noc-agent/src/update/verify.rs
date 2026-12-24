//! Release keys, signatures, and the rules a release must pass before it may run here.
use super::BuildInfo;
use noc_domain::action::Msg;
use noc_proto::release::Manifest;
use ring::rand::SecureRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::path::Path;

const PUBLIC: &str = "nocpk1_";
const SECRET: &str = "nocsk1_";

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// An ed25519 public key a host trusts for releases (`nocpk1_<64 hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn parse(s: &str) -> Option<PublicKey> {
        let b = unhex(s.trim().strip_prefix(PUBLIC)?)?;
        Some(PublicKey(b.try_into().ok()?))
    }
    pub fn text(&self) -> String {
        format!("{PUBLIC}{}", hex(&self.0))
    }
    /// Short name used in signature files.
    pub fn id(&self) -> String {
        hex(&self.0[..8])
    }
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(msg, sig)
            .is_ok()
    }
}

/// The release signing key. Lives only where releases are made, never on a hub or an agent.
pub struct SecretKey(Ed25519KeyPair);

impl SecretKey {
    /// A new key and the text to store it as.
    pub fn generate() -> anyhow::Result<(SecretKey, String)> {
        let mut seed = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| anyhow::anyhow!("no random numbers from the system"))?;
        let text = format!("{SECRET}{}", hex(&seed));
        let key = SecretKey::parse(&text).ok_or_else(|| anyhow::anyhow!("key generation"))?;
        Ok((key, text))
    }
    pub fn parse(s: &str) -> Option<SecretKey> {
        let seed = unhex(s.trim().strip_prefix(SECRET)?)?;
        Ed25519KeyPair::from_seed_unchecked(&seed)
            .ok()
            .map(SecretKey)
    }
    pub fn public(&self) -> PublicKey {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.0.public_key().as_ref());
        PublicKey(k)
    }
    /// The signature file for `m` (its `key` field is filled in).
    pub fn sign(&self, mut m: Manifest) -> Result<String, String> {
        m.key = self.public().id();
        m.check()?;
        let sig = self.0.sign(m.signed_text().as_bytes());
        Ok(m.render(&hex(sig.as_ref())))
    }
}

/// Read the pinned keys: one per line, `#` starts a comment. The error says what to do.
pub fn read_keys(path: &Path) -> Result<Vec<PublicKey>, Msg> {
    let shown = path.display().to_string();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Msg::new(
                "no_key",
                format!(
                    "No release key on this host: put the public key from `noc keygen` in {shown}"
                ),
            )
            .with("path", shown));
        }
        Err(e) => {
            return Err(
                Msg::new("bad_key", format!("Cannot read {shown}: {}", e.kind()))
                    .with("path", shown),
            );
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let me = rustix::process::geteuid().as_raw();
        if let Ok(m) = std::fs::metadata(path)
            && (m.mode() & 0o022 != 0 || (m.uid() != 0 && m.uid() != me))
        {
            return Err(Msg::new(
                "key_perms",
                format!(
                    "{shown} can be changed by other users: chown root {shown} && chmod 644 {shown}"
                ),
            )
            .with("path", shown));
        }
    }
    let mut keys = Vec::new();
    for l in text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
    {
        keys.push(PublicKey::parse(l).ok_or_else(|| {
            Msg::new(
                "bad_key",
                format!(
                    "{shown} holds a line that is not a release key (nocpk1_ and 64 hex digits)"
                ),
            )
            .with("path", &shown)
        })?);
    }
    if keys.is_empty() {
        return Err(Msg::new(
            "no_key",
            format!("{shown} is empty: put the public key from `noc keygen` in it"),
        )
        .with("path", shown));
    }
    Ok(keys)
}

/// Parse a signature file and check it against the pinned keys.
pub fn open(text: &str, keys: &[PublicKey]) -> Result<Manifest, Msg> {
    let (m, sig) = Manifest::parse(text).map_err(|e| {
        Msg::new(
            "bad_signature",
            format!("The signature file is not valid: {e}"),
        )
    })?;
    let Some(k) = keys.iter().find(|k| k.id() == m.key) else {
        return Err(Msg::new(
            "wrong_key",
            format!(
                "The release is signed with key {}, which this host does not trust",
                m.key
            ),
        )
        .with("key", &m.key));
    };
    let sig = unhex(&sig).unwrap_or_default();
    if !k.verify(m.signed_text().as_bytes(), &sig) {
        return Err(Msg::new(
            "bad_signature",
            "The signature does not match; the release was changed after signing",
        ));
    }
    Ok(m)
}

/// Whether a correctly signed release may replace the running build.
pub fn acceptable(m: &Manifest, me: &BuildInfo, os: &str, arch: &str) -> Result<(), Msg> {
    if (m.os.as_str(), m.arch.as_str()) != (os, arch) {
        return Err(Msg::new(
            "wrong_platform",
            format!(
                "The release is for {}-{}, this host is {os}-{arch}",
                m.os, m.arch
            ),
        ));
    }
    if me.built <= 0 {
        return Err(unknown_build());
    }
    if m.build == me.build {
        return Err(Msg::new(
            "same_build",
            format!("This host already runs build {}", me.build),
        )
        .with("build", &me.build));
    }
    if m.built <= me.built {
        return Err(Msg::new(
            "older_build",
            format!(
                "Build {} is not newer than the running build {}; to go back, run `noc update-rollback` on the host",
                m.build, me.build
            ),
        )
        .with("build", &m.build)
        .with("running", &me.build));
    }
    Ok(())
}

pub fn unknown_build() -> Msg {
    Msg::new(
        "unknown_build",
        "The running agent does not know its own build time, so older releases cannot be told apart: update it by hand once",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(built: i64) -> Manifest {
        Manifest {
            version: "2.0.0".into(),
            build: format!("b{built}"),
            built,
            os: "linux".into(),
            arch: "amd64".into(),
            size: 3,
            sha256: "ab".repeat(32),
            key: String::new(),
        }
    }
    fn me(built: i64) -> BuildInfo {
        BuildInfo {
            version: "2.0.0".into(),
            build: format!("b{built}"),
            built,
        }
    }

    /// RFC 8032, section 7.1, test 1: the key format is plain ed25519.
    #[test]
    fn known_vector() {
        let sk = SecretKey::parse(
            "nocsk1_9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        assert_eq!(
            sk.public().text(),
            "nocpk1_d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(sk.public().id(), "d75a980182b10ab7");
    }

    #[test]
    fn signed_release_opens_only_with_its_key_and_unchanged() {
        let (sk, text) = SecretKey::generate().unwrap();
        assert_eq!(SecretKey::parse(&text).unwrap().public(), sk.public());
        let (other, _) = SecretKey::generate().unwrap();
        let f = sk.sign(m(5)).unwrap();
        assert_eq!(open(&f, &[other.public(), sk.public()]).unwrap().built, 5);
        assert_eq!(open(&f, &[other.public()]).unwrap_err().code, "wrong_key");
        for (a, b) in [
            ("built=5", "built=6"),
            ("os=linux", "os=darwin"),
            ("sha256=ab", "sha256=cd"),
            ("size=3", "size=4"),
            ("version=2.0.0", "version=2.0.1"),
        ] {
            let e = open(&f.replace(a, b), &[sk.public()]).unwrap_err();
            assert_eq!(e.code, "bad_signature", "{a}");
        }
        // Signed by a stranger who claims the trusted key's id.
        let forged = other
            .sign(m(5))
            .unwrap()
            .replace(&other.public().id(), &sk.public().id());
        assert_eq!(
            open(&forged, &[sk.public()]).unwrap_err().code,
            "bad_signature"
        );
    }

    #[test]
    fn downgrades_and_foreign_platforms_are_refused() {
        let code = |r: Result<(), Msg>| r.err().map(|e| e.code).unwrap_or_default();
        assert_eq!(code(acceptable(&m(6), &me(5), "linux", "amd64")), "");
        assert_eq!(
            code(acceptable(&m(5), &me(5), "linux", "amd64")),
            "same_build"
        );
        assert_eq!(
            code(acceptable(&m(4), &me(5), "linux", "amd64")),
            "older_build"
        );
        let mut twin = m(5);
        twin.build = "other".into();
        assert_eq!(
            code(acceptable(&twin, &me(5), "linux", "amd64")),
            "older_build"
        );
        assert_eq!(
            code(acceptable(&m(6), &me(5), "linux", "arm64")),
            "wrong_platform"
        );
        assert_eq!(
            code(acceptable(&m(6), &me(0), "linux", "amd64")),
            "unknown_build"
        );
    }

    #[test]
    fn key_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("update.pub");
        assert_eq!(read_keys(&p).unwrap_err().code, "no_key");
        std::fs::write(&p, "# nothing\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert_eq!(read_keys(&p).unwrap_err().code, "no_key");
        let (sk, secret) = SecretKey::generate().unwrap();
        std::fs::write(&p, format!("# main\n{} # 2026\n", sk.public().text())).unwrap();
        assert_eq!(read_keys(&p).unwrap(), vec![sk.public()]);
        // A secret key (or anything else) is not a public key, and is not echoed.
        std::fs::write(&p, &secret).unwrap();
        let e = read_keys(&p).unwrap_err();
        assert!(e.code == "bad_key" && !e.msg.contains(&secret[7..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&p, sk.public().text()).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert_eq!(read_keys(&p).unwrap_err().code, "key_perms");
        }
    }
}
