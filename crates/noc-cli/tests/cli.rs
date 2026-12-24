#![cfg(feature = "hub")]
use assert_cmd::Command;
use std::process::{Child, Stdio};
use std::time::Duration;

const TOKEN: &str = "tok-0123456789abcdef0123456789ab";
const KEY: &str = "key-0123456789abcdef0123456789ab";

fn noc() -> Command {
    Command::cargo_bin("noc").unwrap()
}

#[test]
fn version_starts_with_the_package_version() {
    for flag in ["version", "--version", "-V"] {
        let o = noc().arg(flag).assert().success().get_output().clone();
        let text = String::from_utf8(o.stdout).unwrap();
        // The first word stays the bare version; scripts parse it.
        assert_eq!(
            text.split_whitespace().next(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        if let Some((_, rest)) = text.trim_end().split_once(' ') {
            let (build, day) = rest
                .strip_prefix('(')
                .and_then(|r| r.strip_suffix(')'))
                .and_then(|r| r.split_once(", "))
                .expect(&text);
            assert!(build.len() >= 12, "{text}");
            assert!(day.parse::<jiff::civil::Date>().is_ok(), "{text}");
        }
    }
}

#[test]
fn missing_files_say_what_to_do() {
    let d = tempfile::tempdir().unwrap();
    let out = noc()
        .args(["agent", "--token-file"])
        .arg(d.path().join("none"))
        .assert()
        .failure()
        .get_output()
        .clone();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("create it"), "{err}");
}

#[test]
fn short_secret_is_rejected_without_echo() {
    let d = tempfile::tempdir().unwrap();
    let short = d.path().join("short.key");
    std::fs::write(&short, "supersecret\n").unwrap();
    let ok = d.path().join("ok.token");
    std::fs::write(&ok, TOKEN).unwrap();
    // hub: both secrets are checked; agent: the token.
    let out = noc()
        .args(["hub", "--listen", "127.0.0.1:0", "--data"])
        .arg(d.path().join("data"))
        .arg("--agent-token-file")
        .arg(&ok)
        .arg("--login-key-file")
        .arg(&short)
        .assert()
        .failure()
        .code(1)
        .get_output()
        .clone();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(short.to_str().unwrap()), "{err}");
    assert!(!err.contains("supersecret"), "{err}");

    let out = noc()
        .args(["hub", "--listen", "127.0.0.1:0", "--data"])
        .arg(d.path().join("data"))
        .arg("--agent-token-file")
        .arg(&short)
        .arg("--login-key-file")
        .arg(&ok)
        .assert()
        .failure()
        .code(1)
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&out.stderr).contains("too short"));

    let empty = d.path().join("empty");
    std::fs::write(&empty, "  \n").unwrap();
    noc()
        .args(["agent", "--token-file"])
        .arg(&empty)
        .assert()
        .failure()
        .code(1);
}

#[test]
fn bad_cidr_exits_1_naming_it() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("t");
    std::fs::write(&t, TOKEN).unwrap();
    let out = noc()
        .args([
            "hub",
            "--listen",
            "127.0.0.1:0",
            "--allow",
            "10.0.0.0/99",
            "--data",
        ])
        .arg(d.path().join("data"))
        .arg("--agent-token-file")
        .arg(&t)
        .arg("--login-key-file")
        .arg(&t)
        .assert()
        .failure()
        .code(1)
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&out.stderr).contains("10.0.0.0/99"));
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn hub_and_ingest_smoke() {
    let d = tempfile::tempdir().unwrap();
    let tf = d.path().join("agent.token");
    let kf = d.path().join("login.key");
    std::fs::write(&tf, TOKEN).unwrap();
    std::fs::write(&kf, KEY).unwrap();
    let data = d.path().join("data");
    let port = free_port();
    let bin = assert_cmd::cargo::cargo_bin("noc");
    let _hub = Kill(
        std::process::Command::new(bin)
            .args(["hub", "--listen", &format!("127.0.0.1:{port}"), "--data"])
            .arg(&data)
            .arg("--agent-token-file")
            .arg(&tf)
            .arg("--login-key-file")
            .arg(&kf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let base = format!("http://127.0.0.1:{port}");
    let c = reqwest::Client::new();
    let body = serde_json::json!({"host":"smoke-host","events":[{
        "id":"smoke-1","ts":1700000000000i64,"last":1700000000000i64,"count":1,
        "host":"smoke-host","cat":"SYS","sev":"info","msg":"smoke event"}]});
    let mut ready = false;
    for _ in 0..30 {
        if let Ok(r) = c
            .post(format!("{base}/api/ingest"))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            && r.status().is_success()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "hub not ready within 3 s");

    // Not set up yet: login asks for setup; the old login key works as the setup code.
    let r = c
        .post(format!("{base}/api/login"))
        .json(&serde_json::json!({"password": "smoke password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    let r = c
        .post(format!("{base}/api/auth/setup"))
        .json(&serde_json::json!({"code": KEY, "password": "smoke password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert!(!data.join("setup-code").exists());
    let r = c
        .post(format!("{base}/api/login"))
        .json(&serde_json::json!({"password": "smoke password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let cookie = r.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_string();

    let snap = c
        .get(format!("{base}/api/snapshot"))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(snap.contains("smoke-host"), "no host in snapshot");
    assert!(snap.contains("smoke event"), "no ingested event");
    assert!(snap.contains("hub-start"), "no hub-start event");

    let today = jiff::Zoned::now().strftime("%Y-%m-%d").to_string();
    assert!(data.join(format!("events-{today}.jsonl")).exists());
}

#[test]
fn setup_code_and_reset_password() {
    let d = tempfile::tempdir().unwrap();
    let data = d.path();
    // no hub has run yet
    let out = noc()
        .args(["setup-code", "--data"])
        .arg(data)
        .assert()
        .failure()
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&out.stderr).contains("start the hub"));
    // reset writes a fresh code that setup-code then prints
    let out = noc()
        .args(["reset-password", "--data"])
        .arg(data)
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let code = text
        .lines()
        .find_map(|l| l.strip_prefix("setup code: "))
        .expect("code printed")
        .to_string();
    assert_eq!(code.len(), 6);
    noc()
        .args(["setup-code", "--data"])
        .arg(data)
        .assert()
        .success()
        .stdout(format!("{code}\n"));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(data.join("setup-code"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // configured: reset removes the credentials and sessions
    std::fs::write(
        data.join("auth.json"),
        r#"{"passwordHash":"x","createdMs":1,"updatedMs":1}"#,
    )
    .unwrap();
    std::fs::write(data.join("sessions.json"), r#"{"sessions":[]}"#).unwrap();
    let out = noc()
        .args(["setup-code", "--data"])
        .arg(data)
        .assert()
        .failure()
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&out.stderr).contains("already set up"));
    noc()
        .args(["reset-password", "--data"])
        .arg(data)
        .assert()
        .success();
    assert!(!data.join("auth.json").exists() && !data.join("sessions.json").exists());
    noc()
        .args(["reset-password", "--data"])
        .arg(data.join("missing"))
        .assert()
        .failure();
}
