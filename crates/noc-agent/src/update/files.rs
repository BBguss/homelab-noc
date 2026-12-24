//! The files of an update. All of them sit next to the running binary: same file system (so
//! renames are atomic), only root can write there, and never `/tmp` (noexec on some NAS).
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Files {
    /// The installed binary.
    pub exe: PathBuf,
    /// The previous binary after a switch (`noc.prev`).
    pub prev: PathBuf,
    /// The downloaded one, until it has proven itself (`.noc.new`).
    pub staged: PathBuf,
    /// Written by the build on trial once the hub accepted a report from it (`.noc.trial`).
    pub ready: PathBuf,
    /// The unconfirmed switch (`.noc.update.json`).
    pub state: PathBuf,
}

/// A switch the hub has not been told the outcome of.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pending {
    pub job: String,
    pub from: String,
    pub to: String,
    /// Starts of the new build since the switch.
    pub starts: u32,
    /// Set when the previous binary was put back: why.
    pub rolled_back: Option<String>,
}

impl Files {
    pub fn new(exe: &Path) -> Files {
        let name = exe
            .file_name()
            .map_or_else(|| "noc".into(), |n| n.to_string_lossy().into_owned());
        let f = |n: String| exe.with_file_name(n);
        Files {
            exe: exe.to_path_buf(),
            prev: f(format!("{name}.prev")),
            staged: f(format!(".{name}.new")),
            ready: f(format!(".{name}.trial")),
            state: f(format!(".{name}.update.json")),
        }
    }

    pub fn dir(&self) -> &Path {
        self.exe.parent().unwrap_or(Path::new("/"))
    }

    pub fn load(&self) -> Option<Pending> {
        serde_json::from_slice(&std::fs::read(&self.state).ok()?).ok()
    }

    pub fn save(&self, p: &Pending) -> io::Result<()> {
        let tmp = self.state.with_extension("tmp");
        write_synced(&tmp, &serde_json::to_vec(p).map_err(io::Error::other)?)?;
        std::fs::rename(&tmp, &self.state)
    }

    pub fn clear(&self) {
        for p in [&self.state, &self.staged, &self.ready] {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Put `src` in place of the binary, atomically, keeping its mode.
    fn install(&self, src: &Path) -> io::Result<()> {
        let mode = std::fs::metadata(&self.exe)?.permissions();
        std::fs::set_permissions(src, mode)?;
        std::fs::rename(src, &self.exe)?;
        self.sync_dir();
        Ok(())
    }

    fn sync_dir(&self) {
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(self.dir()) {
            let _ = d.sync_all();
        }
    }

    /// Keep the running binary as `.prev` and switch to the staged one. On an error the
    /// installed binary is untouched.
    pub fn commit(&self, p: &Pending) -> io::Result<()> {
        copy_synced(&self.exe, &self.prev)?;
        self.save(p)?;
        self.install(&self.staged).inspect_err(|_| self.clear())
    }

    /// Put the previous binary back and remember why.
    pub fn restore(&self, p: &Pending, why: &str) -> io::Result<()> {
        // `.prev` stays: a failure half way must not lose the only good copy.
        copy_synced(&self.prev, &self.staged)?;
        self.save(&Pending {
            rolled_back: Some(why.into()),
            ..p.clone()
        })?;
        self.install(&self.staged)
    }

    /// Exchange the binary and `.prev` (the local `noc update-rollback`).
    pub fn swap(&self) -> io::Result<()> {
        let old = self.exe.with_file_name(".noc.swap");
        copy_synced(&self.exe, &old)?;
        copy_synced(&self.prev, &self.staged)?;
        self.install(&self.staged)?;
        std::fs::rename(&old, &self.prev)?;
        self.clear();
        Ok(())
    }
}

fn write_synced(path: &Path, body: &[u8]) -> io::Result<()> {
    use io::Write;
    let mut f = create_private(path)?;
    f.write_all(body)?;
    f.sync_all()
}

/// Replace `to` with a copy of `from` (content and mode), atomically.
fn copy_synced(from: &Path, to: &Path) -> io::Result<()> {
    let name = to.file_name().unwrap_or_default().to_string_lossy();
    let tmp = to.with_file_name(format!(".{}.tmp", name.trim_start_matches('.')));
    let mut src = std::fs::File::open(from)?;
    let mut dst = create_private(&tmp)?;
    io::copy(&mut src, &mut dst)?;
    dst.set_permissions(src.metadata()?.permissions())?;
    dst.sync_all()?;
    drop(dst);
    std::fs::rename(&tmp, to)
}

/// A new file only the owner can touch; whatever had the name is removed first, so a planted
/// link is never followed.
pub fn create_private(path: &Path) -> io::Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn setup() -> (tempfile::TempDir, Files) {
        let d = tempfile::tempdir().unwrap();
        let f = Files::new(&d.path().join("noc"));
        std::fs::write(&f.exe, "old").unwrap();
        std::fs::set_permissions(&f.exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&f.staged, "new").unwrap();
        (d, f)
    }
    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn commit_then_restore() {
        let (_d, f) = setup();
        let p = Pending {
            job: "j".into(),
            from: "a".into(),
            to: "b".into(),
            ..Default::default()
        };
        f.commit(&p).unwrap();
        assert_eq!((read(&f.exe), read(&f.prev)), ("new".into(), "old".into()));
        let mode = std::fs::metadata(&f.exe).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(!f.staged.exists());
        assert_eq!(f.load().unwrap(), p);
        f.restore(&p, "why").unwrap();
        assert_eq!((read(&f.exe), read(&f.prev)), ("old".into(), "old".into()));
        assert_eq!(f.load().unwrap().rolled_back.as_deref(), Some("why"));
        f.clear();
        assert!(f.load().is_none());
    }

    #[test]
    fn failed_commit_leaves_the_binary() {
        let (_d, f) = setup();
        std::fs::remove_file(&f.staged).unwrap();
        assert!(f.commit(&Pending::default()).is_err());
        assert_eq!(read(&f.exe), "old");
        assert!(f.load().is_none());
    }

    #[test]
    fn swap_goes_both_ways() {
        let (_d, f) = setup();
        assert!(f.swap().is_err(), "nothing to go back to");
        assert_eq!(read(&f.exe), "old");
        std::fs::write(&f.prev, "older").unwrap();
        f.swap().unwrap();
        assert_eq!(
            (read(&f.exe), read(&f.prev)),
            ("older".into(), "old".into())
        );
        f.swap().unwrap();
        assert_eq!(read(&f.exe), "old");
    }
}
