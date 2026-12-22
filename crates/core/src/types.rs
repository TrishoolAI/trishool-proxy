//! The shapes every front door (desktop app, CLI, Docker) reads. Serialized as JSON to the UI.
//! None of these ever hold a prompt, an answer, an API key or a token in full.

use serde::{Deserialize, Serialize};
use trishool_attest::ApprovedRelease;

/// Trishool's KMS (`key_provider` id in a box's event log). Our KMS gives keys only to the OS
/// images and composes the platform allows, so checking it stands in for the platform's list.
/// Overridable with `TRISHOOL_ADMISSION_KEY_PROVIDER_ID`.
/// Trishool's operator keys (`GET /v1/public/operator-key` on each gateway): sign operator and
/// box cards. Built in, never learned online; overridable with `TRISHOOL_OPERATOR_KEY`.
pub const PROD_OPERATOR_KEY: &str = "nJs33gOoXNSNX4lnZSFroB9UP5XY-HIW7SMLiIocJQ4";
pub const DEV_OPERATOR_KEY: &str = "lEmFko7NrRjTz_mlsUnue7OCOkaSyJBI5GZ1MsFqbkw";
/// The default: production.
pub const TRISHOOL_OPERATOR_KEY: &str = PROD_OPERATOR_KEY;
pub const PROD_GATEWAY: &str = "https://api.trishool.ai";
pub const DEV_GATEWAY: &str = "https://api-dev.trishool.ai";

/// The operator key to check cards with for `gateway`. A built-in key (or none) follows the
/// gateway, so pointing a proxy at prod or dev just works; a key someone set themselves, or any
/// gateway that isn't ours, is used as saved.
pub fn operator_key_for(gateway: &str, saved: &str) -> String {
    let saved = saved.trim();
    let built_in = saved.is_empty() || saved == PROD_OPERATOR_KEY || saved == DEV_OPERATOR_KEY;
    match gateway.trim().trim_end_matches('/') {
        PROD_GATEWAY if built_in => PROD_OPERATOR_KEY.to_owned(),
        DEV_GATEWAY if built_in => DEV_OPERATOR_KEY.to_owned(),
        _ => saved.to_owned(),
    }
}
pub const TRISHOOL_KMS_ID: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004e34797f0cdfafc0062eeb9451bc18436213c18022f92e4fefbd9800616bc680da295dfbd58b94397c96d4836bde3db9a6987cd71caeef45158f3846cf60524bc";

/// Is the proxy protecting requests right now?
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Not started. The Local API refuses inference.
    #[default]
    Off,
    /// Starting the Local API and proving the first box.
    Starting,
    /// Local API up; requests are sealed to proven boxes.
    Protected,
    /// A check failed; the Local API refuses inference until it passes again.
    Failed,
    /// The gateway can't be reached; retrying.
    Offline,
}

/// Why something failed, in a machine word and plain words.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Problem {
    pub code: String,
    pub plain: String,
    /// What the user can do about it.
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LocalApi {
    /// e.g. http://127.0.0.1:8787/v1
    pub url: String,
    pub port: u16,
    pub listening: bool,
    /// Bound to a non-loopback address (Docker / --allow-network-access).
    pub network_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SessionTotals {
    pub requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub errors: u64,
    pub since_ms: u64,
}

/// One request through the proxy. Ids and counts only: never content. (Rows written before 12 Dec
/// 2026 also carry the proxy's old receipt verdict; it is ignored when read.)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageRecord {
    pub id: String,
    pub at_ms: u64,
    /// Which local token was used: an agent id ("claude-code", "codex"...) or "default".
    pub agent: String,
    pub model: String,
    /// Full server id of the box, empty when none was reached.
    pub box_id: String,
    pub stream: bool,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub latency_ms: u64,
    /// "ok" | "error"
    pub status: String,
    pub error_code: Option<String>,
    /// The box's trust when it answered: `tee` | `operator_attested`; None when no box was reached.
    #[serde(default)]
    pub trust: Option<String>,
    /// The gateway's receipt id (`x-receipt-id`): checkable on the website. None when none came.
    #[serde(default)]
    pub receipt_id: Option<String>,
}

/// A box this proxy proved itself, for the box-proof panel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxProof {
    pub server_id: String,
    /// "bx-" + last 4 of the server id, as on the website.
    pub short: String,
    pub model: String,
    pub gpu_count: u64,
    pub os_image_hash: Option<String>,
    pub compose_hash: Option<String>,
    pub app_id: Option<String>,
    pub release_id: Option<String>,
    pub weights_hash: Option<String>,
    pub card_expires_ms: u64,
    pub proven_at_ms: u64,
    /// `false` for an operator-attested box (no TEE).
    #[serde(default = "yes")]
    pub tee: bool,
    /// `tee` | `operator_attested`.
    #[serde(default)]
    pub trust: String,
    /// e.g. "operator-attested (proved by operator)".
    #[serde(default)]
    pub trust_label: String,
}

fn yes() -> bool {
    true
}

/// A coding agent the proxy can point at its Local API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInfo {
    pub id: String,
    pub name: String,
    /// "chat_completions" | "messages" (Anthropic) | "responses"
    pub protocol: String,
    /// Found on this machine (its config folder or binary exists).
    pub installed: bool,
    pub connected: bool,
    /// The model the agent was connected with.
    pub model: Option<String>,
    /// The file the proxy writes when connecting.
    pub config_path: String,
    /// After connecting: what the user must do (e.g. "Restart `opencode`").
    pub after_connect: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelInfo {
    pub id: String,
    /// A sealed box serves it (only these work through the proxy).
    pub sealed: bool,
}

/// What a connect would change, for --dry-run and the confirm sheet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentPlan {
    pub agent: String,
    pub config_path: String,
    /// Plain-words summary of each change.
    pub changes: Vec<String>,
    /// Hash of the file as read; connect refuses if it changed since (like Phala's --revision).
    pub revision: String,
}

/// Which kinds of box this proxy will seal to. Parsed from the `box_trust` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxTrust {
    /// Any box the gateway offers that proves itself (TEE or operator-attested).
    All,
    /// TEE boxes only: operator-attested boxes are refused before sealing (`tee_only`).
    TeeOnly,
    /// Operator-attested (non-TEE) boxes only: TEE boxes are refused before sealing
    /// (`non_tee_only`).
    NonTeeOnly,
    /// Not one of the three names. Fails closed: every box is refused (`box_trust_unknown`),
    /// never read as `All`.
    Unknown,
}

impl BoxTrust {
    /// Exact names only (surrounding spaces ignored); anything else is `Unknown`.
    pub fn parse(v: &str) -> Self {
        match v.trim() {
            "all" => Self::All,
            "tee_only" => Self::TeeOnly,
            "non_tee_only" => Self::NonTeeOnly,
            _ => Self::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::TeeOnly => "tee_only",
            Self::NonTeeOnly => "non_tee_only",
            Self::Unknown => "box_trust_unknown",
        }
    }
}

/// User settings (no secrets: those live in the keychain or the owner-only secrets file).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub gateway_url: String,
    pub port: u16,
    /// Address the Local API binds. Loopback unless `allow_network_access`.
    pub listen_address: String,
    pub allow_network_access: bool,
    /// Extra Host header values accepted (e.g. "host.docker.internal").
    pub client_hosts: Vec<String>,
    /// Send the keyed prefix hint (better cache hits; Trishool never sees text).
    pub prefix_hint: bool,
    /// Start protection when the app opens.
    pub connect_on_launch: bool,
    pub open_at_login: bool,
    /// dstack-verifier base URL for the TDX check (empty = built-in check when available).
    pub verifier_url: String,
    /// SHA-256 (hex) of the verifier certificate's public key (SPKI). Required for a verifier on
    /// another machine, which must use https; empty for one on this machine.
    #[serde(default)]
    pub verifier_pin: String,
    pub nras_url: String,
    pub nras_keys_url: String,
    /// The approved release a box must prove.
    pub release: ApprovedRelease,
    /// The platform's operator key (Ed25519, base64url, 43 characters), pinned here. Needed to
    /// accept operator-attested (non-TEE) boxes; empty = they are refused. Never learned online.
    pub operator_key: String,
    /// Where the operator cards are served. Empty = the gateway URL.
    pub platform_url: String,
    /// Box trust: which kinds of box this proxy will seal to, even if the gateway offers another.
    /// `all` (default), `tee_only` or `non_tee_only`; anything else is unknown and refuses every
    /// box (see [`BoxTrust`]). Hidden (not shown in the app); Trishool staff set it per account or
    /// key, so the gateway doesn't offer the other kind. This is the proxy's own belt-and-braces
    /// copy. Set with `TRISHOOL_BOX_TRUST` (or the older `TRISHOOL_TEE_ONLY`).
    pub box_trust: String,
    /// The old on/off setting, read from settings files written before box trust. Folded into
    /// `box_trust` on load and never written back.
    #[serde(skip_serializing)]
    pub tee_only: Option<bool>,
    /// "system" | "light" | "dark"
    pub appearance: String,
    pub notifications: bool,
    /// Reseller mode (`trishool-proxy serve --reseller` or `TRISHOOL_RESELLER=1`): the server
    /// profile a reseller runs beside its own servers. Every Local API guard stays as it is
    /// (Host, Origin, local token, not protected). What changes: the keychain is never used,
    /// nothing per request is written to disk (counts stay in memory, in `/health` and in the
    /// logs) and logs are JSON. Never saved: it comes from the command line or the environment
    /// on each start.
    #[serde(skip)]
    pub reseller: bool,
    /// Testing mode: proof enforcement OFF (`TRISHOOL_PROOF_ENFORCE=off` or
    /// `serve --proof-enforce off`; only the exact word `off` turns it off). Every check still
    /// runs; a box that fails its proof is logged and sent to anyway, and the answer says so.
    /// Never saved (false = enforced, so a settings file can't switch it off).
    #[serde(skip)]
    pub proof_not_enforced: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            gateway_url: PROD_GATEWAY.into(),
            port: 8787,
            listen_address: "127.0.0.1".into(),
            allow_network_access: false,
            client_hosts: Vec::new(),
            prefix_hint: true,
            connect_on_launch: true,
            open_at_login: false,
            verifier_url: "http://localhost:8080".into(),
            verifier_pin: String::new(),
            nras_url: "https://nras.attestation.nvidia.com/v3/attest/gpu".into(),
            nras_keys_url: "https://nras.attestation.nvidia.com/.well-known/jwks.json".into(),
            release: ApprovedRelease {
                os_image_hash: String::new(),
                compose_hashes: Vec::new(),
                app_id: String::new(),
                key_provider_id: TRISHOOL_KMS_ID.into(),
                tee_variants: Vec::new(),
            },
            operator_key: TRISHOOL_OPERATOR_KEY.into(),
            platform_url: String::new(),
            box_trust: BoxTrust::All.name().into(),
            tee_only: None,
            appearance: "system".into(),
            notifications: true,
            reseller: false,
            proof_not_enforced: false,
        }
    }
}

/// Everything the Overview screen needs, in one call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub version: String,
    pub protection: Protection,
    pub protected_since_ms: Option<u64>,
    pub problem: Option<Problem>,
    pub signed_in: bool,
    /// Last 4 characters of the API key, e.g. "…9f2a".
    pub key_hint: Option<String>,
    pub gateway_url: String,
    pub local_api: LocalApi,
    /// Masked local token, e.g. "sk-tri-local-••••3kQ".
    pub token_hint: String,
    pub session: SessionTotals,
    pub recent: Vec<UsageRecord>,
    pub agents: Vec<AgentInfo>,
    pub boxes: Vec<BoxProof>,
    /// The approved release is filled in (else protection can't start).
    pub release_configured: bool,
}
