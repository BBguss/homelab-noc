//! Agent updates end to end: a real hub and a real agent binary in a temp dir, releases signed
//! with `noc sign`, and fake binaries for the bad ones.
#![cfg(all(feature = "hub", target_os = "linux"))]
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "tok-0123456789abcdef0123456789ab";
const PW: &str = "correct horse battery";
const MARK: &str = "NOC-BUILD-INFO:v1|";

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn noc(args: &[&str]) -> (bool, String) {
    let o = Command::new(assert_cmd::cargo::cargo_bin("noc"))
        .args(args)
        .output()
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    (
        o.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn put(p: &Path, body: &[u8]) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The binary with another build id in its stamp (same length, so nothing moves).
fn restamp(bin: &[u8], digit: u8, later_ms: i64) -> (Vec<u8>, String) {
    let mut out = bin.to_vec();
    let mut build = String::new();
    let mut at = 0;
    while let Some(i) = out[at..]
        .windows(MARK.len())
        .position(|w| w == MARK.as_bytes())
    {
        at += i + MARK.len();
        let f: Vec<(usize, usize)> = {
            let mut v = vec![];
            let mut s = at;
            for (k, c) in out[at..out.len().min(at + 200)].iter().enumerate() {
                if *c == b'|' {
                    v.push((s, at + k));
                    s = at + k + 1;
                }
            }
            v
        };
        let Some(&[_, (a, b), (c, d)]) = f.get(..3) else {
            continue;
        };
        let Some(ms) = std::str::from_utf8(&out[c..d])
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
        else {
            continue;
        };
        let new = (ms + later_ms).to_string();
        assert_eq!(
            new.len(),
            d - c,
            "the test needs a build made in a git tree"
        );
        out[c..d].copy_from_slice(new.as_bytes());
        out[a..a + 12].fill(digit);
        build = String::from_utf8(out[a..b].to_vec()).unwrap();
    }
    assert!(!build.is_empty(), "no stamp in the test binary");
    (out, build)
}

struct Lab {
    dir: tempfile::TempDir,
    port: u16,
    base: String,
    http: reqwest::Client,
    cookie: String,
    hub: Option<Kill>,
    agent: Option<Kill>,
    bin: Vec<u8>,
    build: String,
}

/// The test build without debug info: with it, it is over the size limit for a release.
fn program(dir: &Path) -> Vec<u8> {
    let built = assert_cmd::cargo::cargo_bin("noc");
    let small = dir.join("stripped");
    let ok = Command::new("strip")
        .arg("-o")
        .arg(&small)
        .arg(&built)
        .status()
        .is_ok_and(|s| s.success());
    std::fs::read(if ok { &small } else { &built }).unwrap()
}

impl Lab {
    fn p(&self, s: &str) -> PathBuf {
        self.dir.path().join(s)
    }

    async fn new(timeout_secs: u64) -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let bin = program(dir.path());
        let (_, v) = noc(&["version"]);
        let build = v
            .split_once('(')
            .and_then(|(_, r)| r.split_once(','))
            .expect("the test needs a build made in a git tree")
            .0
            .to_string();
        let mut l = Lab {
            dir,
            port,
            base: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::new(),
            cookie: String::new(),
            hub: None,
            agent: None,
            bin,
            build,
        };
        for d in ["data/dl", "bin", "etc"] {
            std::fs::create_dir_all(l.p(d)).unwrap();
        }
        std::fs::write(l.p("etc/token"), TOKEN).unwrap();
        std::fs::write(l.p("etc/allow"), "update\n").unwrap();
        let key = l.p("etc/key");
        let (ok, out) = noc(&["keygen", "--out", key.to_str().unwrap()]);
        assert!(ok, "{out}");
        put(&l.p("bin/noc"), &l.bin);
        l.start_hub();
        let mut up = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if l.http.get(&l.base).send().await.is_ok() {
                up = true;
                break;
            }
        }
        assert!(up, "hub does not answer");
        let code = std::fs::read_to_string(l.p("data/setup-code")).unwrap();
        let body = json!({ "code": code.trim(), "password": PW });
        let r = l
            .http
            .post(format!("{}/api/auth/setup", l.base))
            .json(&body);
        assert!(r.send().await.unwrap().status().is_success());
        let r = l
            .http
            .post(format!("{}/api/login", l.base))
            .json(&json!({ "password": PW }))
            .send()
            .await
            .unwrap();
        let c = r.headers()["set-cookie"].to_str().unwrap();
        l.cookie = c.split(';').next().unwrap().to_string();
        l.start_agent(timeout_secs);
        l
    }

    fn start_hub(&mut self) {
        let c = Command::new(assert_cmd::cargo::cargo_bin("noc"))
            .args([
                "hub",
                "--listen",
                &format!("127.0.0.1:{}", self.port),
                "--data",
            ])
            .arg(self.p("data"))
            .arg("--agent-token-file")
            .arg(self.p("etc/token"))
            .arg("--login-key-file")
            .arg(self.p("etc/no-key"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.hub = Some(Kill(c));
    }

    fn start_agent(&mut self, timeout_secs: u64) {
        let log = std::fs::File::create(self.p("agent.log")).unwrap();
        let c = Command::new(self.p("bin/noc"))
            .args(["agent", "--host", "pi", "--hub", &self.base, "--token-file"])
            .arg(self.p("etc/token"))
            .arg("--actions-file")
            .arg(self.p("etc/allow"))
            .arg("--actions-dir")
            .arg(self.p("etc/state"))
            .arg("--update-key-file")
            .arg(self.p("etc/key.pub"))
            .args(["--docker-socket", "/nonexistent", "--update-timeout-secs"])
            .arg(timeout_secs.to_string())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.agent = Some(Kill(c));
    }

    /// Put a signed release on the hub.
    fn release(&self, body: &[u8]) {
        let b = self.p("data/dl/noc-linux-amd64");
        let b = if cfg!(target_arch = "aarch64") {
            self.p("data/dl/noc-linux-arm64")
        } else {
            b
        };
        put(&b, body);
        let key = self.p("etc/key");
        let (ok, out) = noc(&[
            "sign",
            "--allow-dirty",
            "--key",
            key.to_str().unwrap(),
            b.to_str().unwrap(),
        ]);
        assert!(ok, "{out}");
    }

    async fn get(&self, path: &str) -> Value {
        let r = self
            .http
            .get(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .send()
            .await;
        match r {
            Ok(r) => r.json().await.unwrap_or_default(),
            Err(_) => Value::Null,
        }
    }

    async fn row(&self) -> Value {
        let v = self.get("/api/agents").await;
        let hosts = v["hosts"].as_array().cloned().unwrap_or_default();
        hosts
            .into_iter()
            .find(|h| h["host"] == "pi")
            .unwrap_or_default()
    }

    async fn wait(&self, what: &str, secs: u64, f: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            let r = self.row().await;
            if f(&r) {
                return r;
            }
            let log = std::fs::read_to_string(self.p("agent.log")).unwrap_or_default();
            assert!(Instant::now() < end, "{what}: {r}\n{log}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn update(&self) -> String {
        self.wait("can update", 40, |r| r["canUpdate"] == true)
            .await;
        let r = self
            .http
            .post(format!("{}/api/agents/update", self.base))
            .header("cookie", &self.cookie)
            .header("x-noc-csrf", "1")
            .json(&json!({ "host": "pi", "password": PW }))
            .send()
            .await
            .unwrap();
        let v: Value = r.json().await.unwrap();
        v["job"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{v}"))
            .to_string()
    }

    async fn job(&self, id: &str) -> Value {
        let v = self.get("/api/actions").await;
        let jobs = v["jobs"].as_array().cloned().unwrap_or_default();
        jobs.into_iter().find(|j| j["id"] == id).unwrap_or_default()
    }

    async fn finished(&self, id: &str, secs: u64) -> Value {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            let j = self.job(id).await;
            let st = j["state"].as_str().unwrap_or_default();
            if ["done", "failed", "rolled_back", "refused", "expired"].contains(&st) {
                return j;
            }
            let log = std::fs::read_to_string(self.p("agent.log")).unwrap_or_default();
            assert!(Instant::now() < end, "job still open: {j}\n{log}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn installed(&self) -> Vec<u8> {
        std::fs::read(self.p("bin/noc")).unwrap()
    }

    fn same_process(&mut self) -> bool {
        matches!(self.agent.as_mut().unwrap().0.try_wait(), Ok(None))
    }

    /// A script that passes for a newer noc build and then runs `agent_body`.
    fn fake(&self, build: &str, agent_body: &str) -> Vec<u8> {
        let (os, arch) = (
            "linux",
            if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "amd64"
            },
        );
        let ver = env!("CARGO_PKG_VERSION");
        // Later than this build, not in the future.
        let ms = jiff::Timestamp::now().as_millisecond();
        format!(
            "#!/bin/sh\n# {MARK}{ver}|{build}|{ms}|{os}|{arch}|\n\
             if [ \"$1\" = version ]; then echo '{ver} ({build}, x)'; exit 0; fi\n{agent_body}\n"
        )
        .into_bytes()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_releases_cost_nothing_then_a_good_one_goes_in() {
    let mut l = Lab::new(6).await;
    let old = l.installed();

    // Crashes at start.
    l.release(&l.fake("cccccccccccc", "echo boom >&2; exit 1"));
    let id = l.update().await;
    let j = l.finished(&id, 40).await;
    assert_eq!(
        (j["state"].as_str(), j["msg"]["code"].as_str()),
        (Some("rolled_back"), Some("trial_crashed")),
        "{j}"
    );
    assert_eq!(l.installed(), old);

    // Starts, never reaches the hub.
    l.release(&l.fake("dddddddddddd", "exec sleep 60"));
    let id = l.update().await;
    let j = l.finished(&id, 40).await;
    assert_eq!(
        (j["state"].as_str(), j["msg"]["code"].as_str()),
        (Some("rolled_back"), Some("trial_timeout")),
        "{j}"
    );
    assert_eq!(l.installed(), old);

    let (good, build) = restamp(&l.bin, b'e', 1_000);
    // Changed on the way: same size, valid signature file, other content.
    l.release(&good);
    let name = format!(
        "data/dl/noc-linux-{}",
        if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        }
    );
    let mut evil = good.clone();
    *evil.last_mut().unwrap() ^= 1;
    put(&l.p(&name), &evil);
    let id = l.update().await;
    let j = l.finished(&id, 40).await;
    assert_eq!(
        (j["state"].as_str(), j["msg"]["code"].as_str()),
        (Some("failed"), Some("bad_download")),
        "{j}"
    );
    assert_eq!(l.installed(), old);

    // The real thing.
    put(&l.p(&name), &good);
    let id = l.update().await;
    let j = l.finished(&id, 60).await;
    assert_eq!(j["state"], "done", "{j}");
    l.wait("new build reports", 20, |r| r["build"] == build.as_str())
        .await;
    assert_eq!(l.installed(), good);
    assert_eq!(std::fs::read(l.p("bin/noc.prev")).unwrap(), old);
    assert!(l.same_process(), "the service manager must not notice");
    let left: Vec<_> = std::fs::read_dir(l.p("bin"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left.len(), 2, "only noc and noc.prev stay: {left:?}");

    // An older, correctly signed build is not offered, and the host can go back itself.
    l.release(&l.bin.clone());
    l.wait("older is refused", 40, |r| {
        r["updateReason"]["code"] == "up_to_date"
    })
    .await;
    let bin = l.p("bin/noc");
    let (ok, out) = noc(&["update-rollback", "--bin", bin.to_str().unwrap()]);
    assert!(ok && out.contains("Restart the agent"), "{out}");
    assert_eq!(l.installed(), old);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_that_loses_the_hub_after_the_switch_goes_back_by_itself() {
    let mut l = Lab::new(4).await;
    let old = l.installed();
    let (good, _) = restamp(&l.bin, b'e', 1_000);
    l.release(&good);
    l.update().await;
    // The trial succeeded and the switch follows a few seconds later: take the hub away.
    let ready = l.p("bin/.noc.trial");
    let end = Instant::now() + Duration::from_secs(40);
    while !ready.exists() {
        assert!(Instant::now() < end, "no trial");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    l.hub = None;
    let mut switched = false;
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let now = l.installed();
        if now == good {
            switched = true;
        } else if switched {
            break;
        }
        let log = std::fs::read_to_string(l.p("agent.log")).unwrap_or_default();
        assert!(
            Instant::now() < end,
            "switched={switched}, never went back\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(l.installed(), old);
    assert!(l.same_process());

    // The hub comes back without the job; the result still lands on the host's timeline.
    l.start_hub();
    let build = l.build.clone();
    l.wait("old build reports", 40, |r| r["build"] == build.as_str())
        .await;
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let snap = l.get("/api/snapshot").await.to_string();
        if snap.contains("did not reach the hub within 4 s") && snap.contains("action.rolled_back")
        {
            break;
        }
        assert!(Instant::now() < end, "no rollback event");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
