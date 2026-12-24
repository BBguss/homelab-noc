//! HTTP client pushing `Ingest` bodies to the hub (`agent.go` push).
use anyhow::{Context, bail};
use noc_proto::Ingest;
use std::time::Duration;

pub struct Sender {
    client: reqwest::Client,
    url: String,
    token: String,
}

impl Sender {
    pub fn new(hub: &str, token: &str) -> anyhow::Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()?,
            url: format!("{}/api/ingest", hub.trim_end_matches('/')),
            token: token.to_string(),
        })
    }

    /// Succeeds only when the hub answers 204.
    pub async fn push(&self, ingest: &Ingest) -> anyhow::Result<()> {
        let resp = self
            .client
            .post(&self.url)
            .bearer_auth(&self.token)
            .json(ingest)
            .send()
            .await
            .map_err(|e| e.without_url())
            .context("request failed")?;
        if resp.status() != reqwest::StatusCode::NO_CONTENT {
            bail!("hub answered {}", resp.status());
        }
        Ok(())
    }
}
