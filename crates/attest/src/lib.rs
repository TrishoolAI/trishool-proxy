//! A customer's check of one box's proof (port of the platform's
//! `features/admission/customer_proof.py`). Fails closed: any doubt is a [`Refused`].
//!
//! STUB: the public API below is fixed; the body is being ported.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The box release we admit. Hex compared without case or `0x`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovedRelease {
    pub os_image_hash: String,
    pub compose_hashes: Vec<String>,
    pub app_id: String,
    pub key_provider_id: String,
    /// dstack-verifier `tee_variant`s accepted. Empty = Google TDX only.
    #[serde(default)]
    pub tee_variants: Vec<String>,
    /// TCB statuses accepted. Empty = any (still shown).
    #[serde(default)]
    pub tcb_statuses: Vec<String>,
}

/// A refusal: `code` is the machine word (e.g. `card_expired`, `wrong_compose`).
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("box proof refused: {code}")]
pub struct Refused {
    pub code: String,
}

impl Refused {
    pub fn new(code: impl Into<String>) -> Self {
        Self { code: code.into() }
    }
}

/// What a passed proof tells the customer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Verdict {
    pub e2e_key: Option<String>,
    pub receipt_key: Option<String>,
    pub subject: Value,
    pub gpu_count: usize,
    pub tcb_status: Option<String>,
    pub not_after_ms: Option<u64>,
    /// Facts for the UI's box-proof panel (os_image_hash, compose_hash, app_id, key_provider_id,
    /// tee_variant, keyset_digest...). Never secrets.
    pub facts: Value,
}

/// Checks the CPU (TDX) proof: answers dstack-verifier's `/verify` JSON shape.
pub trait CpuVerifier: Send + Sync {
    fn verify<'a>(&'a self, attestation_hex: &'a str) -> BoxFut<'a, Result<Value, Refused>>;
}

/// Checks GPU evidences (old boxes) with NVIDIA NRAS: one claims object per GPU.
pub trait GpuVerifier: Send + Sync {
    fn verify<'a>(&'a self, evidences: &'a [Value], nonce_hex: &'a str)
    -> BoxFut<'a, Result<Vec<Value>, Refused>>;
}

/// Checks a box's `attest_result` for the customer's own `nonce` (64 hex).
pub async fn check(
    _answer: &Value,
    _nonce: &str,
    _card: Option<&[u8]>,
    _release: &ApprovedRelease,
    _cpu: &dyn CpuVerifier,
    _gpu: &dyn GpuVerifier,
    _now_ms: u64,
) -> Result<Verdict, Refused> {
    Err(Refused::new("not_implemented"))
}
