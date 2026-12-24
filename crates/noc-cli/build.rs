//! Compiles the build id into the binary: commit (12 hex, `-dirty` when tracked sources were
//! changed) and commit time.
//!
//! `NOC_BUILD` and `NOC_BUILT` (unix seconds, `git log -1 --format=%ct`) win over git, for
//! builds from a tarball. Without either the build is "unknown" and still compiles.
//!
//! Re-runs only when a commit, a checkout or the sources change. The git index is left out:
//! `git status` rewrites it, which would rebuild for nothing.
use std::path::{Path, PathBuf};
use std::process::Command;

/// What ends up in the binary, relative to the workspace.
const SOURCES: [&str; 4] = ["crates", "web", "Cargo.toml", "Cargo.lock"];

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn from_git(root: &Path) -> Option<(String, i64)> {
    // A tarball unpacked inside some other repository is not ours.
    let top = git(root, &["rev-parse", "--show-toplevel"])?;
    if Path::new(&top).canonicalize().ok()? != root.canonicalize().ok()? {
        return None;
    }
    let git_dir = PathBuf::from(git(root, &["rev-parse", "--absolute-git-dir"])?);
    // logs/HEAD changes with every commit, reset and checkout, also in a linked worktree.
    for p in [git_dir.join("HEAD"), git_dir.join("logs/HEAD")] {
        if p.exists() {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }
    for s in SOURCES {
        println!("cargo:rerun-if-changed={}", root.join(s).display());
    }
    let mut build = git(root, &["rev-parse", "--short=12", "HEAD"])?;
    let built = git(root, &["log", "-1", "--format=%ct"])?.parse().ok()?;
    let mut status = vec!["status", "--porcelain", "--"];
    status.extend(SOURCES);
    if !git(root, &status)?.is_empty() {
        build.push_str("-dirty");
    }
    Some((build, built))
}

fn from_env() -> Option<(String, i64)> {
    let build = std::env::var("NOC_BUILD").ok().filter(|b| !b.is_empty())?;
    assert!(
        build.len() <= 64
            && build
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "NOC_BUILD may only hold letters, digits, '.', '_' and '-' (at most 64)"
    );
    let built = std::env::var("NOC_BUILT")
        .unwrap_or_default()
        .parse()
        .expect("NOC_BUILT must be the commit time in unix seconds when NOC_BUILD is set");
    Some((build, built))
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=NOC_BUILD");
    println!("cargo:rerun-if-env-changed=NOC_BUILT");
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    let root = Path::new(&var("CARGO_MANIFEST_DIR")).join("../..");
    let (build, built) = from_env().or_else(|| from_git(&root)).unwrap_or_default();
    let os = match var("CARGO_CFG_TARGET_OS").as_str() {
        "macos" => "darwin".to_string(),
        o => o.to_string(),
    };
    let arch = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        a => a.to_string(),
    };
    println!(
        "cargo:rustc-env=NOC_BUILD_INFO={}|{build}|{}|{os}|{arch}|",
        var("CARGO_PKG_VERSION"),
        built * 1000
    );
}
