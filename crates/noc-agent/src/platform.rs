//! Which platform this agent was built for, as reported to the hub and used in download
//! names (`noc-<os>-<arch>`).

/// `linux`, `darwin` or `windows` (Go-style names, as in the `/dl/noc-<os>-<arch>` files).
pub const OS: &str = if cfg!(target_os = "macos") {
    "darwin"
} else if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "linux") {
    "linux"
} else {
    std::env::consts::OS
};

/// `amd64`, `arm64`, or Rust's name for anything else.
pub const ARCH: &str = match std::env::consts::ARCH.as_bytes() {
    b"x86_64" => "amd64",
    b"aarch64" => "arm64",
    _ => std::env::consts::ARCH,
};

/// This machine's host name: the kernel's on Linux, without the Bonjour `.local` suffix
/// on macOS, the DNS host name on Windows.
pub fn hostname() -> String {
    #[cfg(target_os = "macos")]
    return crate::collect::cmd::mac_hostname(
        &crate::collect::darwin::sysctl_string("kern.hostname").unwrap_or_default(),
    );
    #[cfg(windows)]
    return crate::collect::windows::dns_hostname();
    #[cfg(not(any(target_os = "macos", windows)))]
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}
