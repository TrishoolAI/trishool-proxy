//! One bounded retry for idempotent calls to outside checkers (port of the platform's
//! `retry_idempotent`). At most two tries, a short jittered pause between them, and never past
//! the caller's deadline. Only a passing outage is tried again (connect failure, timeout,
//! 502/503/504); any other answer comes back as it is. Never use it for calls that change state.

use std::future::Future;
use std::time::Duration;

use rand::Rng;
use tokio::time::Instant;

const TRIES: u32 = 2;
const BACKOFF_SECONDS: (f64, f64) = (0.2, 0.5);
/// A second try with less time than this left would only fail again.
const MIN_TRY_SECONDS: f64 = 0.5;
const RETRY_STATUSES: [u16; 3] = [502, 503, 504];

/// One whole answer: its status and body, both read inside the deadline.
pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// No answer: the transport failed or the deadline passed. The caller names it.
pub(crate) struct NoAnswer;

/// `send(timeout)` makes one try with that per-request timeout.
pub(crate) async fn retry_idempotent<F, Fut>(send: F, deadline: Duration) -> Result<Reply, NoAnswer>
where
    F: Fn(Duration) -> Fut,
    Fut: Future<Output = Result<reqwest::Response, reqwest::Error>>,
{
    let ends_at = Instant::now() + deadline;
    let tries = async {
        let mut tried = 0;
        loop {
            tried += 1;
            let left = ends_at.saturating_duration_since(Instant::now());
            let outcome = async {
                let response = send(left).await?;
                let status = response.status().as_u16();
                let body = response.bytes().await?;
                Ok::<_, reqwest::Error>(Reply {
                    status,
                    body: body.to_vec(),
                })
            }
            .await;
            match outcome {
                Err(error) if error.is_connect() || error.is_timeout() => {
                    if !paused_for_another(tried, ends_at).await {
                        return Err(NoAnswer);
                    }
                }
                Err(_) => return Err(NoAnswer),
                Ok(reply) if !RETRY_STATUSES.contains(&reply.status) => return Ok(reply),
                Ok(reply) => {
                    if !paused_for_another(tried, ends_at).await {
                        return Ok(reply);
                    }
                }
            }
        }
    };
    tokio::time::timeout(deadline, tries)
        .await
        .unwrap_or(Err(NoAnswer))
}

async fn paused_for_another(tried: u32, ends_at: Instant) -> bool {
    let (low, high) = BACKOFF_SECONDS;
    let step = f64::from(rand::thread_rng().gen_range(0u32..=1000)) / 1000.0;
    let wait = low + (high - low) * step;
    let left = ends_at
        .saturating_duration_since(Instant::now())
        .as_secs_f64();
    if tried >= TRIES || left - wait < MIN_TRY_SECONDS {
        return false;
    }
    tokio::time::sleep(Duration::from_secs_f64(wait)).await;
    true
}
