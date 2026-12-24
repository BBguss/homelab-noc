//! Channel senders. HTTP channels are built as a plain request (`build_http`, unit-testable) and
//! sent with reqwest; SMTP goes through lettre. Error texts are scrubbed of secrets.
use crate::config::{ChannelKind, SmtpSecurity};
use crate::message::Rendered;
use noc_domain::severity::Severity;
use serde_json::{Value, json};
use std::time::Duration;

pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);
pub const TELEGRAM_API: &str = "https://api.telegram.org";

/// Base URLs that differ in tests.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub telegram: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            telegram: TELEGRAM_API.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ReqBody {
    Json(Value),
    Text(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpReq {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: ReqBody,
}

/// ntfy priority 1-5 (5 = urgent).
pub fn ntfy_priority(sev: Severity) -> u8 {
    match sev {
        Severity::Crit => 5,
        Severity::Warn => 4,
        Severity::Notice => 3,
        Severity::Info => 2,
    }
}

fn ascii_header(s: &str) -> String {
    // HTTP header values must be visible ASCII; keep it readable.
    s.chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else {
                '?'
            }
        })
        .take(200)
        .collect()
}

/// POST request for an HTTP channel; `None` for SMTP.
pub fn build_http(kind: &ChannelKind, r: &Rendered, ep: &Endpoints) -> Option<HttpReq> {
    Some(match kind {
        ChannelKind::Telegram { bot_token, chat_id } => HttpReq {
            url: format!(
                "{}/bot{bot_token}/sendMessage",
                ep.telegram.trim_end_matches('/')
            ),
            headers: vec![],
            body: ReqBody::Json(json!({
                "chat_id": chat_id,
                "text": r.text,
                "disable_web_page_preview": true,
            })),
        },
        ChannelKind::Discord { webhook_url } => HttpReq {
            url: webhook_url.clone(),
            headers: vec![],
            body: ReqBody::Json(json!({
                "content": r.text.chars().take(1900).collect::<String>(),
                "allowed_mentions": {"parse": []},
            })),
        },
        ChannelKind::Ntfy {
            server,
            topic,
            token,
        } => {
            let mut headers = vec![
                ("Title".to_string(), ascii_header(&r.title)),
                ("Priority".into(), ntfy_priority(r.sev).to_string()),
                ("Tags".into(), format!("noc,{}", r.kind)),
            ];
            if !token.is_empty() {
                headers.push(("Authorization".into(), format!("Bearer {token}")));
            }
            HttpReq {
                url: format!("{}/{topic}", server.trim_end_matches('/')),
                headers,
                body: ReqBody::Text(r.text.clone()),
            }
        }
        ChannelKind::Webhook { url, bearer } => {
            let mut headers = vec![];
            if !bearer.is_empty() {
                headers.push(("Authorization".into(), format!("Bearer {bearer}")));
            }
            HttpReq {
                url: url.clone(),
                headers,
                body: ReqBody::Json(r.json.clone()),
            }
        }
        ChannelKind::Smtp { .. } => return None,
    })
}

/// Replace every secret value in `s` with `***`.
pub fn scrub(s: &str, secrets: &[String]) -> String {
    let mut out = s.to_string();
    for v in secrets {
        if v.len() >= 4 {
            out = out.replace(v.as_str(), "***");
        }
    }
    out
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(SEND_TIMEOUT)
        .connect_timeout(SEND_TIMEOUT)
        .user_agent(concat!("noc-hub/", env!("CARGO_PKG_VERSION")))
        .build()
        .unwrap_or_default()
}

async fn send_http(client: &reqwest::Client, req: HttpReq) -> Result<(), String> {
    let mut b = client.post(&req.url).timeout(SEND_TIMEOUT);
    for (k, v) in &req.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b = match req.body {
        ReqBody::Json(v) => b.json(&v),
        ReqBody::Text(t) => b
            .header("Content-Type", "text/plain; charset=utf-8")
            .body(t),
    };
    let resp = b.send().await.map_err(|e| {
        // reqwest errors carry the URL, which may hold a token: drop it.
        let e = e.without_url();
        if e.is_timeout() {
            "timeout".to_string()
        } else if e.is_connect() {
            format!("connect: {e}")
        } else {
            e.to_string()
        }
    })?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp.text().await.unwrap_or_default();
    let body: String = body.chars().take(200).collect();
    Err(format!("HTTP {}: {}", status.as_u16(), body.trim()))
}

/// The e-mail for an SMTP channel.
pub fn build_email(kind: &ChannelKind, r: &Rendered) -> Result<lettre::Message, String> {
    let ChannelKind::Smtp { from, to, .. } = kind else {
        return Err("not an smtp channel".into());
    };
    let mut b = lettre::Message::builder()
        .from(from.parse().map_err(|_| "bad from address".to_string())?)
        .subject(r.title.clone());
    for t in to {
        b = b.to(t.parse().map_err(|_| format!("bad recipient {t}"))?);
    }
    b.header(lettre::message::header::ContentType::TEXT_PLAIN)
        .body(r.text.clone())
        .map_err(|e| e.to_string())
}

async fn send_smtp(kind: &ChannelKind, r: &Rendered) -> Result<(), String> {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
    let ChannelKind::Smtp {
        host,
        port,
        security,
        username,
        password,
        ..
    } = kind
    else {
        return Err("not an smtp channel".into());
    };
    let email = build_email(kind, r)?;
    let b = match security {
        SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host),
        SmtpSecurity::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host),
        SmtpSecurity::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            host.as_str(),
        )),
    }
    .map_err(|e| format!("smtp: {e}"))?;
    let mut b = b.port(*port).timeout(Some(SEND_TIMEOUT));
    if !username.is_empty() {
        b = b.credentials(Credentials::new(username.clone(), password.clone()));
    }
    let t = b.build();
    match tokio::time::timeout(SEND_TIMEOUT, t.send(email)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("smtp: {e}")),
        Err(_) => Err("timeout".into()),
    }
}

/// One attempt on one channel.
pub async fn send_once(
    client: &reqwest::Client,
    kind: &ChannelKind,
    r: &Rendered,
    ep: &Endpoints,
) -> Result<(), String> {
    let res = match build_http(kind, r, ep) {
        Some(req) => send_http(client, req).await,
        None => send_smtp(kind, r).await,
    };
    res.map_err(|e| scrub(&e, &kind.secret_values()))
}

/// `send_once` with `retries` more attempts after `backoff`, `2*backoff`, …
pub async fn send(
    client: &reqwest::Client,
    kind: &ChannelKind,
    r: &Rendered,
    ep: &Endpoints,
    retries: u32,
    backoff: Duration,
) -> Result<(), String> {
    let mut last = String::new();
    for i in 0..=retries {
        if i > 0 {
            tokio::time::sleep(backoff * i).await;
        }
        match send_once(client, kind, r, ep).await {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Lang;
    use crate::message::render;
    use crate::policy::Msg;

    #[test]
    fn email_building() {
        let k = ChannelKind::Smtp {
            host: "smtp.example.com".into(),
            port: 587,
            security: SmtpSecurity::Starttls,
            username: "u".into(),
            password: "p".into(),
            from: "NOC <noc@example.com>".into(),
            to: vec!["ops@example.com".into(), "b@example.com".into()],
        };
        let m = build_email(&k, &render(&Msg::Test, Lang::En)).unwrap();
        let s = String::from_utf8(m.formatted()).unwrap();
        assert!(
            s.contains("Subject: NOC test message: this channel works."),
            "{s}"
        );
        assert!(s.contains("To: ops@example.com, b@example.com"), "{s}");
        assert!(s.contains("From: NOC <noc@example.com>"), "{s}");
        let bad = ChannelKind::Smtp {
            host: "h".into(),
            port: 25,
            security: SmtpSecurity::None,
            username: String::new(),
            password: String::new(),
            from: "not an address".into(),
            to: vec![],
        };
        assert!(build_email(&bad, &render(&Msg::Test, Lang::En)).is_err());
    }

    #[test]
    fn scrub_removes_secrets() {
        assert_eq!(
            scrub("error at /bot123:ABCD/sendMessage", &["123:ABCD".into()]),
            "error at /bot***/sendMessage"
        );
    }
}
