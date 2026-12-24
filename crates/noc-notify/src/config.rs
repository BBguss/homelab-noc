//! Notification settings: channels and global options. Pure data, validation, secret masking
//! (for the API) and secret merging (an empty secret on update keeps the stored one).
use noc_domain::severity::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_CHANNELS: usize = 20;
pub const DEFAULT_NTFY: &str = "https://ntfy.sh";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Id,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Quiet {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "quiet_start")]
    pub start: String,
    #[serde(default = "quiet_end")]
    pub end: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SummaryCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "summary_at")]
    pub at: String,
}

fn quiet_start() -> String {
    "22:00".into()
}
fn quiet_end() -> String {
    "07:00".into()
}
fn summary_at() -> String {
    "08:00".into()
}
fn warn_delay() -> u32 {
    5
}
fn yes() -> bool {
    true
}
fn warn_sev() -> Severity {
    Severity::Warn
}
fn ntfy_server() -> String {
    DEFAULT_NTFY.into()
}

impl Default for Quiet {
    fn default() -> Self {
        Quiet {
            enabled: false,
            start: quiet_start(),
            end: quiet_end(),
        }
    }
}

impl Default for SummaryCfg {
    fn default() -> Self {
        SummaryCfg {
            enabled: false,
            at: summary_at(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    #[default]
    Starttls,
    Tls,
    None,
}

/// Channel type and its type-specific settings (`type` tag in JSON).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ChannelKind {
    Telegram {
        #[serde(default)]
        bot_token: String,
        #[serde(default)]
        chat_id: String,
    },
    Discord {
        #[serde(default)]
        webhook_url: String,
    },
    Ntfy {
        #[serde(default = "ntfy_server")]
        server: String,
        #[serde(default)]
        topic: String,
        #[serde(default)]
        token: String,
    },
    Smtp {
        #[serde(default)]
        host: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        security: SmtpSecurity,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        from: String,
        #[serde(default)]
        to: Vec<String>,
    },
    Webhook {
        #[serde(default)]
        url: String,
        #[serde(default)]
        bearer: String,
    },
}

impl ChannelKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            ChannelKind::Telegram { .. } => "telegram",
            ChannelKind::Discord { .. } => "discord",
            ChannelKind::Ntfy { .. } => "ntfy",
            ChannelKind::Smtp { .. } => "smtp",
            ChannelKind::Webhook { .. } => "webhook",
        }
    }

    /// Secret fields by JSON name (encrypted at rest, never returned by the API).
    pub fn secrets_mut(&mut self) -> Vec<(&'static str, &mut String)> {
        match self {
            ChannelKind::Telegram { bot_token, .. } => vec![("bot_token", bot_token)],
            ChannelKind::Discord { webhook_url } => vec![("webhook_url", webhook_url)],
            ChannelKind::Ntfy { token, .. } => vec![("token", token)],
            ChannelKind::Smtp { password, .. } => vec![("password", password)],
            ChannelKind::Webhook { url, bearer } => vec![("url", url), ("bearer", bearer)],
        }
    }

    /// Non-empty secret values (to scrub from error texts).
    pub fn secret_values(&self) -> Vec<String> {
        self.clone()
            .secrets_mut()
            .into_iter()
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Channel {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "warn_sev")]
    pub min_sev: Severity,
    #[serde(flatten)]
    pub kind: ChannelKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub channels: Vec<Channel>,
    #[serde(default = "warn_delay")]
    pub warn_delay_min: u32,
    #[serde(default)]
    pub quiet: Quiet,
    #[serde(default)]
    pub summary: SummaryCfg,
    #[serde(default)]
    pub lang: Lang,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            channels: Vec::new(),
            warn_delay_min: warn_delay(),
            quiet: Quiet::default(),
            summary: SummaryCfg::default(),
            lang: Lang::En,
        }
    }
}

/// `"HH:MM"` → minutes after midnight.
pub fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn http_url(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://"))
        && s.len() > 8
        && !s.contains(char::is_whitespace)
}

fn email_like(s: &str) -> bool {
    let s = s.trim();
    // "Name <a@b>" or "a@b".
    let addr = match (s.rfind('<'), s.ends_with('>')) {
        (Some(i), true) => &s[i + 1..s.len() - 1],
        _ => s,
    };
    matches!(addr.split_once('@'), Some((l, d)) if !l.is_empty() && d.contains('.') && !addr.contains(char::is_whitespace))
}

impl Settings {
    pub fn channel(&self, id: &str) -> Option<&Channel> {
        self.channels.iter().find(|c| c.id == id)
    }

    /// Check values and fill in ids for new channels (`new_id` makes one). Errors are short
    /// English texts naming the field, never a secret value.
    pub fn validate(&mut self, mut new_id: impl FnMut() -> String) -> Result<(), String> {
        if self.channels.len() > MAX_CHANNELS {
            return Err(format!("at most {MAX_CHANNELS} channels"));
        }
        if self.warn_delay_min > 1440 {
            return Err("warn_delay_min must be 0-1440".into());
        }
        if parse_hhmm(&self.quiet.start).is_none() || parse_hhmm(&self.quiet.end).is_none() {
            return Err("quiet hours must be HH:MM".into());
        }
        if parse_hhmm(&self.summary.at).is_none() {
            return Err("summary time must be HH:MM".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &mut self.channels {
            if c.id.is_empty() {
                c.id = new_id();
            }
            if !valid_id(&c.id) || !seen.insert(c.id.clone()) {
                return Err("bad or duplicate channel id".into());
            }
            c.name = c.name.trim().chars().take(60).collect();
            if c.name.is_empty() {
                c.name = c.kind.type_name().into();
            }
            check_kind(&mut c.kind).map_err(|e| format!("{}: {e}", c.name))?;
        }
        Ok(())
    }

    /// Copy stored secrets into channels of `self` whose secret field is empty, matched by id
    /// and type.
    pub fn merge_secrets(&mut self, old: &Settings) {
        for c in &mut self.channels {
            let Some(o) = old.channel(&c.id) else {
                continue;
            };
            if o.kind.type_name() != c.kind.type_name() {
                continue;
            }
            let mut o = o.kind.clone();
            let olds: Vec<(&str, String)> = o
                .secrets_mut()
                .into_iter()
                .map(|(k, v)| (k, v.clone()))
                .collect();
            for (k, v) in c.kind.secrets_mut() {
                if v.trim().is_empty()
                    && let Some((_, ov)) = olds.iter().find(|(ok, _)| *ok == k)
                {
                    *v = ov.clone();
                }
            }
        }
    }

    /// JSON for the API: secret fields removed, `"set": {field: bool}` per channel instead.
    pub fn masked(&self) -> Value {
        let mut s = self.clone();
        let mut chans = Vec::new();
        for c in &mut s.channels {
            let mut set = Map::new();
            for (k, v) in c.kind.secrets_mut() {
                set.insert(k.into(), Value::Bool(!v.is_empty()));
                v.clear();
            }
            let mut v = serde_json::to_value(&*c).unwrap_or(Value::Null);
            if let Value::Object(o) = &mut v {
                for k in set.keys() {
                    o.remove(k);
                }
                o.insert("set".into(), Value::Object(set));
            }
            chans.push(v);
        }
        let mut v = serde_json::to_value(&s).unwrap_or(Value::Null);
        if let Value::Object(o) = &mut v {
            o.insert("channels".into(), Value::Array(chans));
        }
        v
    }
}

fn check_kind(k: &mut ChannelKind) -> Result<(), &'static str> {
    match k {
        ChannelKind::Telegram { bot_token, chat_id } => {
            *bot_token = bot_token.trim().to_string();
            *chat_id = chat_id.trim().to_string();
            if bot_token.is_empty() || bot_token.contains(['/', ' ']) {
                return Err("bot token required");
            }
            if chat_id.is_empty() {
                return Err("chat id required");
            }
        }
        ChannelKind::Discord { webhook_url } => {
            *webhook_url = webhook_url.trim().to_string();
            if !http_url(webhook_url) {
                return Err("webhook URL required (https://…)");
            }
        }
        ChannelKind::Ntfy { server, topic, .. } => {
            *server = server.trim().trim_end_matches('/').to_string();
            if server.is_empty() {
                *server = DEFAULT_NTFY.into();
            }
            *topic = topic.trim().to_string();
            if !http_url(server) {
                return Err("server must be an http(s) URL");
            }
            if topic.is_empty()
                || topic.len() > 64
                || !topic
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return Err("topic required (letters, digits, - and _)");
            }
        }
        ChannelKind::Smtp {
            host,
            port,
            security,
            from,
            to,
            ..
        } => {
            *host = host.trim().to_string();
            if host.is_empty() || host.contains(char::is_whitespace) {
                return Err("SMTP host required");
            }
            if *port == 0 {
                *port = match security {
                    SmtpSecurity::Tls => 465,
                    SmtpSecurity::Starttls => 587,
                    SmtpSecurity::None => 25,
                };
            }
            *from = from.trim().to_string();
            if !email_like(from) {
                return Err("from address required");
            }
            to.retain(|t| !t.trim().is_empty());
            for t in to.iter_mut() {
                *t = t.trim().to_string();
            }
            if to.is_empty() || to.len() > 10 || !to.iter().all(|t| email_like(t)) {
                return Err("1-10 valid recipient addresses required");
            }
        }
        ChannelKind::Webhook { url, bearer } => {
            *url = url.trim().to_string();
            *bearer = bearer.trim().to_string();
            if !http_url(url) {
                return Err("webhook URL required (http(s)://…)");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tg(id: &str, tok: &str) -> Channel {
        Channel {
            id: id.into(),
            name: "TG".into(),
            enabled: true,
            min_sev: Severity::Warn,
            kind: ChannelKind::Telegram {
                bot_token: tok.into(),
                chat_id: "12345".into(),
            },
        }
    }

    #[test]
    fn json_shape_and_defaults() {
        let s: Settings = serde_json::from_str(
            r#"{"channels":[{"type":"ntfy","name":"phone","topic":"noc-test"}]}"#,
        )
        .unwrap();
        assert_eq!(s.warn_delay_min, 5);
        assert_eq!(s.quiet.start, "22:00");
        assert!(!s.summary.enabled);
        let c = &s.channels[0];
        assert!(c.enabled);
        assert_eq!(c.min_sev, Severity::Warn);
        assert!(matches!(&c.kind, ChannelKind::Ntfy { server, .. } if server == DEFAULT_NTFY));
        let v = serde_json::to_value(c).unwrap();
        assert_eq!(v["type"], "ntfy");
    }

    #[test]
    fn masked_hides_secret_values() {
        let mut s = Settings::default();
        s.channels.push(tg("a1", "123:SECRETTOKEN"));
        s.channels.push(Channel {
            id: "w1".into(),
            name: "hook".into(),
            enabled: true,
            min_sev: Severity::Crit,
            kind: ChannelKind::Webhook {
                url: "https://hooks.example.com/abc".into(),
                bearer: String::new(),
            },
        });
        let v = s.masked();
        let txt = v.to_string();
        assert!(!txt.contains("SECRETTOKEN") && !txt.contains("hooks.example.com"));
        assert_eq!(v["channels"][0]["set"]["bot_token"], true);
        assert_eq!(v["channels"][0]["chat_id"], "12345");
        assert!(v["channels"][0].get("bot_token").is_none());
        assert_eq!(v["channels"][1]["set"]["url"], true);
        assert_eq!(v["channels"][1]["set"]["bearer"], false);
    }

    #[test]
    fn merge_keeps_stored_secret_when_blank() {
        let mut old = Settings::default();
        old.channels.push(tg("a1", "123:OLD"));
        let mut new = Settings::default();
        new.channels.push(tg("a1", ""));
        new.channels.push(tg("b2", ""));
        new.merge_secrets(&old);
        assert!(
            matches!(&new.channels[0].kind, ChannelKind::Telegram { bot_token, .. } if bot_token == "123:OLD")
        );
        assert!(
            matches!(&new.channels[1].kind, ChannelKind::Telegram { bot_token, .. } if bot_token.is_empty())
        );
        let mut new2 = Settings::default();
        new2.channels.push(tg("a1", "123:NEW"));
        new2.merge_secrets(&old);
        assert!(
            matches!(&new2.channels[0].kind, ChannelKind::Telegram { bot_token, .. } if bot_token == "123:NEW")
        );
    }

    #[test]
    fn validate_fills_ids_and_rejects_bad_values() {
        let mut s = Settings::default();
        s.channels.push(tg("", "123:abc"));
        let mut n = 0;
        s.validate(|| {
            n += 1;
            format!("c{n}")
        })
        .unwrap();
        assert_eq!(s.channels[0].id, "c1");

        let mut bad = Settings::default();
        bad.channels.push(tg("x", ""));
        assert!(
            bad.validate(|| "y".into())
                .unwrap_err()
                .contains("bot token")
        );

        let mut bad = Settings::default();
        bad.quiet.start = "25:00".into();
        assert!(bad.validate(|| "y".into()).is_err());

        let mut smtp = Settings::default();
        smtp.channels.push(Channel {
            id: "m".into(),
            name: "".into(),
            enabled: true,
            min_sev: Severity::Warn,
            kind: ChannelKind::Smtp {
                host: "smtp.example.com".into(),
                port: 0,
                security: SmtpSecurity::Tls,
                username: "u".into(),
                password: "p".into(),
                from: "NOC <noc@example.com>".into(),
                to: vec!["ops@example.com".into(), " ".into()],
            },
        });
        smtp.validate(|| "z".into()).unwrap();
        assert_eq!(smtp.channels[0].name, "smtp");
        assert!(
            matches!(&smtp.channels[0].kind, ChannelKind::Smtp { port: 465, to, .. } if to.len() == 1)
        );
    }

    #[test]
    fn hhmm() {
        assert_eq!(parse_hhmm("07:30"), Some(450));
        assert_eq!(parse_hhmm("23:59"), Some(1439));
        assert_eq!(parse_hhmm("7:30"), None);
        assert_eq!(parse_hhmm("24:00"), None);
    }
}
