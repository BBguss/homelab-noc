//! The build id compiled in by `build.rs`. It is stored as one marked string, so `noc sign`
//! can read version, build and platform out of a binary it cannot run.
use noc_agent::update::BuildInfo;

const MARK: &str = "NOC-BUILD-INFO:v1|";
static INFO: &str = concat!("NOC-BUILD-INFO:v1|", env!("NOC_BUILD_INFO"));

/// Build id plus the platform the binary is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub info: BuildInfo,
    pub os: String,
    pub arch: String,
}

/// Parse the text after the mark: `version|build|built|os|arch|`.
fn parse(s: &str) -> Option<Stamp> {
    let mut it = s.split('|');
    let mut next = || it.next().map(String::from);
    let (version, build, built) = (next()?, next()?, next()?.parse().ok()?);
    let (os, arch) = (next()?, next()?);
    next()?; // the closing bar
    let ok = |v: &str| noc_proto::release::valid_word(v);
    (ok(&version) && (build.is_empty() || ok(&build)) && ok(&os) && ok(&arch)).then_some(Stamp {
        info: BuildInfo {
            version,
            build,
            built,
        },
        os,
        arch,
    })
}

/// This binary's stamp. Read through `black_box`, so the marked string stays in the binary.
pub fn own() -> BuildInfo {
    let s: &'static str = std::hint::black_box(INFO);
    parse(&s[MARK.len()..]).map_or_else(
        || BuildInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        },
        |s| s.info,
    )
}

/// The stamp inside a noc binary for any platform.
pub fn find(bin: &[u8]) -> Result<Stamp, String> {
    let mark = MARK.as_bytes();
    let mut found: Vec<Stamp> = Vec::new();
    let mut at = 0;
    while let Some(i) = bin[at..].windows(mark.len()).position(|w| w == mark) {
        at += i + mark.len();
        let tail = &bin[at..bin.len().min(at + 256)];
        // The text ends at the first byte that is not printable ASCII.
        let n = tail
            .iter()
            .position(|c| !c.is_ascii_graphic())
            .unwrap_or(tail.len());
        if let Some(s) = std::str::from_utf8(&tail[..n]).ok().and_then(parse)
            && !found.contains(&s)
        {
            found.push(s);
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err("no build stamp in it (not a noc binary, or one from before build ids)".into()),
        _ => Err("more than one build stamp in it".into()),
    }
}

/// `2.0.0-alpha.0 (abc123def456, 2026-12-22)`; only the version when the build is unknown.
pub fn text(b: &BuildInfo) -> String {
    if b.build.is_empty() {
        return b.version.clone();
    }
    let day = jiff::Timestamp::from_millisecond(b.built)
        .map(|t| t.strftime("%Y-%m-%d").to_string())
        .unwrap_or_default();
    format!("{} ({}, {day})", b.version, b.build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_is_found_in_a_binary() {
        let mut b = vec![0u8; 100];
        b.extend(b"NOC-BUILD-INFO:v1|garbage");
        b.push(0);
        let one = b"NOC-BUILD-INFO:v1|2.0.0-alpha.0|abc123def456-dirty|1798000000000|darwin|arm64|next string";
        b.extend(one);
        b.push(0);
        b.extend(one); // the same stamp twice is fine
        let s = find(&b).unwrap();
        assert_eq!(s.info.build, "abc123def456-dirty");
        assert_eq!(s.info.built, 1_798_000_000_000);
        assert_eq!((s.os.as_str(), s.arch.as_str()), ("darwin", "arm64"));
        b.extend(b"NOC-BUILD-INFO:v1|2.0.0|other|1|linux|amd64|");
        assert!(find(&b).unwrap_err().contains("more than one"));
        assert!(find(b"nothing").is_err());
    }

    #[test]
    fn own_stamp_and_text() {
        assert_eq!(own().version, env!("CARGO_PKG_VERSION"));
        let b = BuildInfo {
            version: "2.0.0-alpha.0".into(),
            build: "abc123def456".into(),
            built: 1_798_000_000_000,
        };
        assert_eq!(text(&b), "2.0.0-alpha.0 (abc123def456, 2026-12-23)");
        let unknown = BuildInfo {
            version: "2.0.0".into(),
            ..Default::default()
        };
        assert_eq!(text(&unknown), "2.0.0");
    }
}
