//! The executor's view of the system: run a program (argument vector, optional stdin, no
//! shell), read/write/remove files. Tests substitute a recording fake.
use std::future::Future;
use std::io;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RunOut {
    /// Exit code; `None` when the program could not start, timed out or was killed.
    pub code: Option<i32>,
    /// stdout then stderr.
    pub out: String,
}

impl RunOut {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

pub trait Sys: Send + Sync {
    fn run(&self, argv: &[String], input: Option<&str>) -> impl Future<Output = RunOut> + Send;
    /// File content and mode, `None` when it does not exist.
    fn read(&self, path: &str) -> io::Result<Option<(Vec<u8>, u32)>>;
    /// Replace `path` atomically (parent directories are created).
    fn write(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()>;
    /// Remove `path`; a missing file is fine.
    fn remove(&self, path: &str) -> io::Result<()>;
}

/// Real system. Programs get a fixed `LC_ALL=C`, no stdin unless given, and 60 s.
pub struct RealSys;

const RUN_TIMEOUT: Duration = Duration::from_secs(60);

impl Sys for RealSys {
    async fn run(&self, argv: &[String], input: Option<&str>) -> RunOut {
        use tokio::io::AsyncWriteExt;
        let Some((prog, args)) = argv.split_first() else {
            return RunOut {
                code: None,
                out: "empty command".into(),
            };
        };
        let mut cmd = tokio::process::Command::new(prog);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(if input.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return RunOut {
                    code: None,
                    out: format!("{prog}: {e}"),
                };
            }
        };
        if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
            let _ = stdin.write_all(data.as_bytes()).await;
            drop(stdin);
        }
        match tokio::time::timeout(RUN_TIMEOUT, child.wait_with_output()).await {
            Err(_) => RunOut {
                code: None,
                out: format!("{prog}: timed out after {}s", RUN_TIMEOUT.as_secs()),
            },
            Ok(Err(e)) => RunOut {
                code: None,
                out: format!("{prog}: {e}"),
            },
            Ok(Ok(o)) => {
                let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
                out.push_str(&String::from_utf8_lossy(&o.stderr));
                RunOut {
                    code: o.status.code(),
                    out,
                }
            }
        }
    }

    fn read(&self, path: &str) -> io::Result<Option<(Vec<u8>, u32)>> {
        match std::fs::read(path) {
            Ok(b) => {
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::metadata(path)?.permissions().mode() & 0o7777
                };
                // File modes are a Unix notion; actions only run on Linux.
                #[cfg(not(unix))]
                let mode = 0o644;
                Ok(Some((b, mode)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()> {
        use std::io::Write;
        let p = std::path::Path::new(path);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = p.with_file_name(format!(
            ".{}.noc-tmp",
            p.file_name().and_then(|n| n.to_str()).unwrap_or("f")
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        #[cfg(unix)]
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        #[cfg(not(unix))]
        let _ = mode;
        std::fs::rename(&tmp, p)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
}
