//! Files in the data dir: `notify.json` (settings, secrets sealed with ChaCha20-Poly1305 under
//! `notify.key`), `notify-state.json` (policy state) and `notify-log.jsonl` (last sends).
//! All written 0600, settings and state atomically (tmp + rename).
use crate::config::Settings;
use anyhow::{Context, bail};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SEALED: &str = "enc1:";
pub const LOG_KEEP: usize = 500;
const LOG_SLACK: usize = 100;

pub fn random_bytes(n: usize) -> std::io::Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

/// Write `body` to `path` via a 0600 temp file and rename.
pub fn write_private(path: &Path, body: &[u8]) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("write {}", tmp.display()))?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("rename {}", path.display()))?;
    Ok(())
}

/// Secret sealing with a 32-byte key.
pub struct Cipher(ChaCha20Poly1305);

impl Cipher {
    pub fn new(key: &[u8; 32]) -> Cipher {
        Cipher(ChaCha20Poly1305::new(Key::from_slice(key)))
    }

    /// `enc1:` + hex(nonce ‖ ciphertext); empty stays empty.
    pub fn seal(&self, plain: &str) -> anyhow::Result<String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        let nonce = random_bytes(12)?;
        let ct = self
            .0
            .encrypt(Nonce::from_slice(&nonce), plain.as_bytes())
            .map_err(|_| anyhow::anyhow!("encrypt failed"))?;
        Ok(format!("{SEALED}{}{}", hex::encode(nonce), hex::encode(ct)))
    }

    /// Reverse of `seal`; a value without the prefix is taken as plain text (hand-edited file).
    pub fn open(&self, v: &str) -> anyhow::Result<String> {
        let Some(h) = v.strip_prefix(SEALED) else {
            return Ok(v.to_string());
        };
        let b = hex::decode(h).map_err(|_| anyhow::anyhow!("bad sealed value"))?;
        if b.len() < 12 + 16 {
            bail!("bad sealed value");
        }
        let pt = self
            .0
            .decrypt(Nonce::from_slice(&b[..12]), &b[12..])
            .map_err(|_| anyhow::anyhow!("cannot decrypt (wrong notify.key?)"))?;
        String::from_utf8(pt).map_err(|_| anyhow::anyhow!("bad sealed value"))
    }
}

/// `notify.json` + `notify.key` in `dir`.
pub struct ConfigStore {
    dir: PathBuf,
}

impl ConfigStore {
    pub fn new(dir: &Path) -> ConfigStore {
        ConfigStore {
            dir: dir.to_path_buf(),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("notify.json")
    }
    fn key_path(&self) -> PathBuf {
        self.dir.join("notify.key")
    }

    fn read_key(&self) -> anyhow::Result<Option<[u8; 32]>> {
        match std::fs::read(self.key_path()) {
            Ok(b) => {
                let k: [u8; 32] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("notify.key must be 32 bytes"))?;
                Ok(Some(k))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => bail!("read notify.key: {}", e.kind()),
        }
    }

    fn key_or_create(&self) -> anyhow::Result<[u8; 32]> {
        if let Some(k) = self.read_key()? {
            return Ok(k);
        }
        let b = random_bytes(32)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.key_path())
            .context("create notify.key")?;
        f.write_all(&b)?;
        f.sync_all()?;
        Ok(b.try_into().expect("32 bytes"))
    }

    /// Settings with secrets decrypted; defaults when the file does not exist.
    pub fn load(&self) -> anyhow::Result<Settings> {
        let b = match std::fs::read(self.path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
            Err(e) => bail!("read notify.json: {}", e.kind()),
        };
        let mut s: Settings =
            serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("parse notify.json: {e}"))?;
        let sealed = s.channels.iter_mut().any(|c| {
            c.kind
                .secrets_mut()
                .iter()
                .any(|(_, v)| v.starts_with(SEALED))
        });
        if sealed {
            let key = self
                .read_key()?
                .ok_or_else(|| anyhow::anyhow!("notify.key missing"))?;
            let c = Cipher::new(&key);
            for ch in &mut s.channels {
                for (_, v) in ch.kind.secrets_mut() {
                    *v = c.open(v)?;
                }
            }
        }
        Ok(s)
    }

    pub fn save(&self, s: &Settings) -> anyhow::Result<()> {
        let c = Cipher::new(&self.key_or_create()?);
        let mut s = s.clone();
        for ch in &mut s.channels {
            for (_, v) in ch.kind.secrets_mut() {
                *v = c.seal(v)?;
            }
        }
        write_private(&self.path(), &serde_json::to_vec_pretty(&s)?)
    }
}

/// One line of `notify-log.jsonl`. Never holds a secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: i64,
    pub channel: String,
    #[serde(default)]
    pub channel_name: String,
    #[serde(default)]
    pub channel_type: String,
    /// raised | escalated | cleared | suppressed | summary | test
    pub kind: String,
    #[serde(default)]
    pub alert: String,
    #[serde(default)]
    pub title: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Append-only log trimmed to the last `LOG_KEEP` entries.
pub struct NotifyLog {
    path: PathBuf,
    lines: Mutex<Option<usize>>,
}

impl NotifyLog {
    pub fn new(dir: &Path) -> NotifyLog {
        NotifyLog {
            path: dir.join("notify-log.jsonl"),
            lines: Mutex::new(None),
        }
    }

    fn read_all(&self) -> Vec<LogEntry> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    pub fn append(&self, e: &LogEntry) -> anyhow::Result<()> {
        let mut n = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let count = match *n {
            Some(c) => c,
            None => self.read_all().len(),
        };
        let mut line = serde_json::to_vec(e)?;
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
            .context("open notify-log.jsonl")?;
        f.write_all(&line)?;
        let mut count = count + 1;
        if count > LOG_KEEP + LOG_SLACK {
            let all = self.read_all();
            let keep = &all[all.len().saturating_sub(LOG_KEEP)..];
            let mut body = Vec::new();
            for e in keep {
                body.extend(serde_json::to_vec(e)?);
                body.push(b'\n');
            }
            write_private(&self.path, &body)?;
            count = keep.len();
        }
        *n = Some(count);
        Ok(())
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let _g = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.read_all();
        all.reverse();
        all.truncate(limit);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Channel, ChannelKind};
    use noc_domain::severity::Severity;
    use std::os::unix::fs::PermissionsExt;

    fn settings() -> Settings {
        let mut s = Settings::default();
        s.channels.push(Channel {
            id: "t1".into(),
            name: "tg".into(),
            enabled: true,
            min_sev: Severity::Warn,
            kind: ChannelKind::Telegram {
                bot_token: "123456:EXAMPLE-SECRET".into(),
                chat_id: "-1001".into(),
            },
        });
        s
    }

    #[test]
    fn cipher_roundtrip_and_tamper() {
        let c = Cipher::new(&[7u8; 32]);
        let a = c.seal("hunter2").unwrap();
        let b = c.seal("hunter2").unwrap();
        assert!(a.starts_with(SEALED) && a != b, "random nonce");
        assert_eq!(c.open(&a).unwrap(), "hunter2");
        assert_eq!(c.open("plain").unwrap(), "plain");
        assert_eq!(c.seal("").unwrap(), "");
        let mut t = a.clone();
        t.pop();
        t.push(if a.ends_with('0') { '1' } else { '0' });
        assert!(c.open(&t).is_err());
        assert!(Cipher::new(&[8u8; 32]).open(&a).is_err());
    }

    #[test]
    fn store_encrypts_at_rest_and_roundtrips() {
        let d = tempfile::tempdir().unwrap();
        let st = ConfigStore::new(d.path());
        assert_eq!(st.load().unwrap(), Settings::default());
        st.save(&settings()).unwrap();
        let raw = std::fs::read_to_string(d.path().join("notify.json")).unwrap();
        assert!(!raw.contains("EXAMPLE-SECRET") && raw.contains("enc1:") && raw.contains("-1001"));
        for f in ["notify.json", "notify.key"] {
            let m = std::fs::metadata(d.path().join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600, "{f}");
        }
        assert_eq!(
            std::fs::read(d.path().join("notify.key")).unwrap().len(),
            32
        );
        assert_eq!(st.load().unwrap(), settings());
        // Saving again reuses the key.
        st.save(&settings()).unwrap();
        assert_eq!(st.load().unwrap(), settings());
        std::fs::remove_file(d.path().join("notify.key")).unwrap();
        assert!(st.load().unwrap_err().to_string().contains("notify.key"));
    }

    #[test]
    fn log_is_capped_and_newest_first() {
        let d = tempfile::tempdir().unwrap();
        let log = NotifyLog::new(d.path());
        for i in 0..(LOG_KEEP + LOG_SLACK + 5) {
            log.append(&LogEntry {
                ts: i as i64,
                channel: "c".into(),
                channel_name: "n".into(),
                channel_type: "ntfy".into(),
                kind: "raised".into(),
                alert: "a".into(),
                title: "t".into(),
                ok: true,
                error: None,
            })
            .unwrap();
        }
        let all = log.recent(10_000);
        assert!(all.len() <= LOG_KEEP + LOG_SLACK && all.len() >= LOG_KEEP);
        assert_eq!(all[0].ts, (LOG_KEEP + LOG_SLACK + 4) as i64);
        assert_eq!(log.recent(3).len(), 3);
        let m = std::fs::metadata(d.path().join("notify-log.jsonl"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }
}
