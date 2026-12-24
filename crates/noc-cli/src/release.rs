//! `noc keygen`, `noc sign`, `noc verify`, `noc update-rollback`: the offline side of agent
//! updates (see `noc_agent::update`).
use crate::buildinfo;
use anyhow::{Context, bail};
use noc_agent::update::files::Files;
use noc_agent::update::verify::{self, SecretKey};
use noc_proto::release::{MAX_BINARY, Manifest, sig_name};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Create a release key: `<out>` (secret, 0600) and `<out>.pub`.
pub fn keygen(out: &Path) -> anyhow::Result<()> {
    let mut pub_path = out.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_path = PathBuf::from(pub_path);
    for p in [out, &pub_path] {
        if p.exists() {
            bail!(
                "{} exists already; move it away first (hosts that pinned the old key refuse releases signed with a new one)",
                p.display()
            );
        }
    }
    let (key, secret) = SecretKey::generate()?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(out)
        .with_context(|| format!("create {}", out.display()))?;
    writeln!(f, "{secret}")?;
    f.sync_all()?;
    let public = key.public().text();
    std::fs::write(&pub_path, format!("{public}\n"))
        .with_context(|| format!("create {}", pub_path.display()))?;
    // Agents refuse a key file others can write to, whatever the umask here.
    #[cfg(unix)]
    std::fs::set_permissions(
        &pub_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )?;
    println!(
        "secret key: {} (keep it off the hub and make a backup)",
        out.display()
    );
    println!("public key: {}", pub_path.display());
    println!("{public}");
    Ok(())
}

fn read_binary(p: &Path) -> anyhow::Result<Vec<u8>> {
    let n = std::fs::metadata(p)
        .with_context(|| format!("read {}", p.display()))?
        .len();
    if n > MAX_BINARY {
        bail!("{} is too large for a noc binary", p.display());
    }
    std::fs::read(p).with_context(|| format!("read {}", p.display()))
}

fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    verify::hex(&sha2::Sha256::digest(b))
}

fn manifest(p: &Path, body: &[u8]) -> anyhow::Result<Manifest> {
    let s = buildinfo::find(body).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
    if s.info.build.is_empty() || s.info.built <= 0 {
        bail!(
            "{}: built without a build id; build from the git tree or set NOC_BUILD and NOC_BUILT",
            p.display()
        );
    }
    Ok(Manifest {
        version: s.info.version,
        build: s.info.build,
        built: s.info.built,
        os: s.os,
        arch: s.arch,
        size: body.len() as u64,
        sha256: sha256(body),
        key: String::new(),
    })
}

/// Sign binaries: writes `noc-<os>-<arch>.sig` next to each.
pub fn sign(key: &Path, bins: &[PathBuf], allow_dirty: bool, now_ms: i64) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(key)
        .map_err(|e| anyhow::anyhow!("read key {}: {}", key.display(), e.kind()))?;
    let Some(sk) = SecretKey::parse(&text) else {
        bail!(
            "{} is not a release signing key (make one with `noc keygen`)",
            key.display()
        );
    };
    for b in bins {
        let m = manifest(b, &read_binary(b)?)?;
        if m.build.ends_with("-dirty") && !allow_dirty {
            bail!(
                "{}: build {} has uncommitted changes; commit and rebuild, or pass --allow-dirty",
                b.display(),
                m.build
            );
        }
        // Agents only go forward: a build time in the future would block every later release.
        if m.built > now_ms + 86_400_000 {
            bail!(
                "{}: its build time is in the future; check the clock",
                b.display()
            );
        }
        let out = b.with_file_name(sig_name(&m.os, &m.arch));
        let sig = sk.sign(m.clone()).map_err(|e| anyhow::anyhow!("{e}"))?;
        std::fs::write(&out, sig).with_context(|| format!("write {}", out.display()))?;
        println!(
            "signed {} ({} {}, {}-{})",
            out.display(),
            m.version,
            m.build,
            m.os,
            m.arch
        );
    }
    Ok(())
}

/// Check binaries against their signature files, the way an agent does.
pub fn check(key: &Path, bins: &[PathBuf]) -> anyhow::Result<()> {
    let keys = verify::read_keys(key).map_err(|m| anyhow::anyhow!("{m}"))?;
    for b in bins {
        let body = read_binary(b)?;
        let have = manifest(b, &body)?;
        let sig = b.with_file_name(sig_name(&have.os, &have.arch));
        let text = std::fs::read_to_string(&sig)
            .map_err(|e| anyhow::anyhow!("read {}: {}", sig.display(), e.kind()))?;
        let m =
            verify::open(&text, &keys).map_err(|e| anyhow::anyhow!("{}: {e}", sig.display()))?;
        if (Manifest {
            key: m.key.clone(),
            ..have
        }) != m
        {
            bail!("{} does not belong to {}", sig.display(), b.display());
        }
        println!("ok {} ({} {})", b.display(), m.version, m.build);
    }
    Ok(())
}

/// Exchange the installed binary and the previous one.
pub fn rollback(bin: Option<PathBuf>) -> anyhow::Result<()> {
    let bin = match bin {
        Some(b) => b,
        None => std::env::current_exe()?,
    };
    let f = Files::new(&bin);
    if !f.prev.is_file() {
        bail!(
            "there is no previous binary at {}; run the installer from the Access page instead",
            f.prev.display()
        );
    }
    f.swap().with_context(|| {
        format!(
            "exchange {} and {} (run it as root)",
            f.exe.display(),
            f.prev.display()
        )
    })?;
    println!(
        "{} is the previous binary again; the other one is now {}",
        f.exe.display(),
        f.prev.display()
    );
    println!(
        "Restart the agent: {}",
        if cfg!(target_os = "macos") {
            "sudo launchctl kickstart -k system/local.noc.agent"
        } else if cfg!(windows) {
            "Restart-Service noc-agent"
        } else {
            "sudo systemctl restart noc-agent"
        }
    );
    Ok(())
}
