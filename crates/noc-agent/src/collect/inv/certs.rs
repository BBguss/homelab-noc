//! Certificate expiry: `--cert host:port` does a plain TLS handshake (SNI = host, chain
//! deliberately not verified, so self-signed and private-CA certificates report too) and
//! reads the leaf; `--cert-file /path.pem` reads the first certificate of a PEM file. Only
//! notAfter, issuer and subject are extracted, by a small DER walker, so no X.509 crate
//! is needed. A failed read is data (`err`), not a collector error.
use super::Outcome;
use noc_domain::inv::CertInfo;
use std::sync::Arc;
use std::time::Duration;

const TLS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Parsed {
    pub issuer: String,
    pub subject: String,
    /// notAfter, unix ms.
    pub not_after: i64,
}

/// One DER element: `(tag, content, rest)`.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let l0 = *d.get(1)?;
    let (len, off) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in d.get(2..2 + n)? {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + n)
    };
    let end = off.checked_add(len)?;
    Some((tag, d.get(off..end)?, d.get(end..)?))
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime (`YYMMDDHHMMSSZ`, years 50-99 are 19xx) or GeneralizedTime (`YYYYMMDDHHMMSSZ`)
/// to unix ms.
pub fn parse_time(tag: u8, s: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(s).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let f = |i: usize| rest.get(i..i + 2)?.parse::<i64>().ok();
    let (mo, d, h, mi, se) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some((days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se) * 1000)
}

/// Common name of an X.501 Name (falling back to the organisation); empty when neither.
fn name_text(name: &[u8]) -> String {
    let (mut cn, mut org) = (None, None);
    let mut sets = name;
    while let Some((_, set, rest)) = tlv(sets) {
        sets = rest;
        let mut atvs = set;
        while let Some((_, atv, r)) = tlv(atvs) {
            atvs = r;
            let Some((0x06, oid, v)) = tlv(atv) else {
                continue;
            };
            let Some((_, val, _)) = tlv(v) else { continue };
            let text = String::from_utf8_lossy(val).into_owned();
            match oid {
                [0x55, 0x04, 0x03] => cn = cn.or(Some(text)),
                [0x55, 0x04, 0x0a] => org = org.or(Some(text)),
                _ => {}
            }
        }
    }
    cn.or(org).unwrap_or_default()
}

/// Issuer, subject and notAfter of a DER certificate.
pub fn parse_der(der: &[u8]) -> Option<Parsed> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let (first, _, mut rest) = tlv(tbs)?;
    if first == 0xa0 {
        rest = tlv(rest)?.2; // the first element was the version; skip the serial too
    }
    let (_, _, rest) = tlv(rest)?; // signature algorithm
    let (_, issuer, rest) = tlv(rest)?;
    let (0x30, validity, rest) = tlv(rest)? else {
        return None;
    };
    let (_, subject, _) = tlv(rest)?;
    let (_, _, after) = tlv(validity)?; // notBefore
    let (t, na, _) = tlv(after)?;
    Some(Parsed {
        issuer: name_text(issuer),
        subject: name_text(subject),
        not_after: parse_time(t, na)?,
    })
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// DER of the first `CERTIFICATE` block of a PEM text.
pub fn pem_first_cert(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    let i = pem.find(BEGIN)? + BEGIN.len();
    let j = pem[i..].find("-----END CERTIFICATE-----")? + i;
    b64(&pem[i..j])
}

fn info(target: &str, kind: &str, r: Result<Parsed, String>) -> CertInfo {
    match r {
        Ok(p) => CertInfo {
            target: target.into(),
            kind: kind.into(),
            issuer: p.issuer,
            subject: p.subject,
            not_after: p.not_after,
            err: String::new(),
        },
        Err(e) => CertInfo {
            target: target.into(),
            kind: kind.into(),
            err: e.chars().take(80).collect(),
            ..Default::default()
        },
    }
}

fn read_file(path: &str) -> Result<Parsed, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let der = pem_first_cert(&text).ok_or("no PEM certificate")?;
    parse_der(&der).ok_or_else(|| "unparsable certificate".to_string())
}

/// Accepts any server certificate: we only want to read it.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn handshake(target: &str) -> Result<Parsed, String> {
    let host = target
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(['[', ']']))
        .ok_or("expected host:port")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "bad host name".to_string())?;
    let tcp = tokio::net::TcpStream::connect(target)
        .await
        .map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("no certificate sent")?;
    parse_der(leaf.as_ref()).ok_or_else(|| "unparsable certificate".to_string())
}

async fn probe(target: &str) -> CertInfo {
    let r = match tokio::time::timeout(TLS_TIMEOUT, handshake(target)).await {
        Ok(r) => r,
        Err(_) => Err("timeout".into()),
    };
    info(target, "tls", r)
}

pub struct Certs {
    /// `host:port` endpoints from `--cert`.
    pub tls: Vec<String>,
    /// PEM paths from `--cert-file`.
    pub files: Vec<String>,
}

impl Certs {
    pub fn new(tls: Vec<String>, files: Vec<String>) -> Self {
        Certs { tls, files }
    }

    pub async fn sample(&self) -> Outcome<Vec<CertInfo>> {
        let tls: Vec<String> = self
            .tls
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let files: Vec<String> = self
            .files
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if tls.is_empty() && files.is_empty() {
            return Outcome::Absent("no certificate targets (--cert, --cert-file)".into());
        }
        let mut set = tokio::task::JoinSet::new();
        for (i, t) in tls.into_iter().enumerate() {
            set.spawn(async move { (i, probe(&t).await) });
        }
        let n = self.tls.len();
        for (i, f) in files.into_iter().enumerate() {
            set.spawn(async move {
                let r = tokio::task::spawn_blocking({
                    let f = f.clone();
                    move || read_file(&f)
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                (n + i, info(&f, "file", r))
            });
        }
        let mut got = Vec::new();
        while let Some(r) = set.join_next().await {
            match r {
                Ok(c) => got.push(c),
                Err(e) => return Outcome::Error(format!("cert task: {e}")),
            }
        }
        got.sort_by_key(|(i, _)| *i);
        Outcome::Ok(got.into_iter().map(|(_, c)| c).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> String {
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/inv/certs/selfsigned.pem"
        ))
        .unwrap()
    }

    #[test]
    fn times() {
        // 2026-11-30 12:00:00 UTC
        assert_eq!(parse_time(0x17, b"261130120000Z"), Some(1_796_040_000_000));
        assert_eq!(
            parse_time(0x18, b"20261130120000Z"),
            Some(1_796_040_000_000)
        );
        // two-digit years 50..99 are 19xx
        assert_eq!(parse_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(parse_time(0x17, b"991231235959Z"), Some(946_684_799_000));
        assert_eq!(parse_time(0x17, b"261330120000Z"), None);
        assert_eq!(parse_time(0x17, b"2611301200Z"), None);
        assert_eq!(parse_time(0x17, b"261130120000"), None);
    }

    #[test]
    fn fixture_pem() {
        let der = pem_first_cert(&fixture()).unwrap();
        let p = parse_der(&der).unwrap();
        assert_eq!(p.issuer, "noc.example.test");
        assert_eq!(p.subject, "noc.example.test");
        // 2126-11-06 02:03:32 UTC (GeneralizedTime)
        assert_eq!(p.not_after, 4_949_604_212_000);
    }

    #[test]
    fn rejects_garbage() {
        assert!(pem_first_cert("nothing").is_none());
        assert!(parse_der(&[]).is_none());
        assert!(parse_der(&[0x30, 0x03, 0x01, 0x02]).is_none());
        assert!(parse_der(b"hello world, not a cert").is_none());
    }

    #[test]
    fn file_target() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/inv/certs/selfsigned.pem"
        );
        let c = info(p, "file", read_file(p));
        assert!(c.err.is_empty() && c.not_after > 0);
        let c = info("/no/such.pem", "file", read_file("/no/such.pem"));
        assert!(!c.err.is_empty() && c.not_after == 0);
    }

    #[tokio::test]
    async fn plain_tcp_is_an_error_not_a_panic() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
            }
        });
        let c = probe(&addr).await;
        assert!(!c.err.is_empty(), "{c:?}");
        assert_eq!(c.not_after, 0);
    }
}
