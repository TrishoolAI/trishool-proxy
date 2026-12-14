//! dstack-verifier over HTTP (v0.6.6's `POST /verify`): the service that checks a box's CPU
//! proof (Intel's quote, Google's vTPM, the boot log replayed to the OS image and compose
//! hash). It answers facts; [`crate::check`] decides. A server error or no answer is
//! `dstack_verifier_unavailable`, never a pass; a proof it cannot read (4xx) is "not valid".

use std::time::Duration;

use serde_json::{Value, json};

use crate::retry::retry_idempotent;
use crate::{BoxFut, CpuVerifier, Refused};

/// The whole call, a second try included, ends within this. It may fetch Intel and Google
/// collateral on a cold cache; the hub waits 45 s for a whole check.
pub const DSTACK_VERIFIER_DEADLINE: Duration = Duration::from_secs(25);

fn not_valid() -> Value {
    json!({"is_valid": false, "details": {}})
}

/// A [`CpuVerifier`] that asks a dstack-verifier service (e.g. `http://127.0.0.1:8080`).
pub struct DstackVerifierHttp {
    url: String,
    client: reqwest::Client,
    deadline: Duration,
}

impl DstackVerifierHttp {
    /// `base_url` is the service root; `/verify` is added.
    pub fn new(base_url: &str, client: reqwest::Client) -> Self {
        Self {
            url: format!("{}/verify", base_url.trim_end_matches('/')),
            client,
            deadline: DSTACK_VERIFIER_DEADLINE,
        }
    }

    /// Changes the whole-call deadline (tests, or a slower link).
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    async fn ask(&self, attestation_hex: &str) -> Result<Value, Refused> {
        let unavailable = || Refused::new("dstack_verifier_unavailable");
        let body = json!({"attestation": attestation_hex});
        let reply = retry_idempotent(
            |timeout| {
                self.client
                    .post(&self.url)
                    .json(&body)
                    .timeout(timeout)
                    .send()
            },
            self.deadline,
        )
        .await
        .map_err(|_| unavailable())?;
        if (400..500).contains(&reply.status) {
            // It couldn't read the proof: the box's fault, so a refusal, not an outage.
            tracing::info!(status = reply.status, "attest.dstack_verifier_refused");
            return Ok(not_valid());
        }
        if reply.status != 200 {
            return Err(unavailable());
        }
        let answer: Value = serde_json::from_slice(&reply.body).map_err(|_| unavailable())?;
        Ok(if answer.is_object() {
            answer
        } else {
            not_valid()
        })
    }
}

impl CpuVerifier for DstackVerifierHttp {
    fn verify<'a>(&'a self, attestation_hex: &'a str) -> BoxFut<'a, Result<Value, Refused>> {
        Box::pin(self.ask(attestation_hex))
    }
}
