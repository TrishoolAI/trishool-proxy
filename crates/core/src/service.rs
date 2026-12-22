//! The background service: one per machine, shared by the desktop app, the CLI and Docker.
//!
//! It owns the settings, the secret store, the usage log, the agent connections, the request
//! engine and the Local API listener. Turning protection on means: build the engine, list the
//! models, then prove one sealed box end to end (route → attest → check). Only a passed proof
//! opens the Local API for inference; any failure leaves it refusing (fail closed).
//!
//! ```text
//!   Off ──start──► Starting ──proof passes──► Protected ──stop──► Off
//!                     │                           │
//!                     └──proof refused──► Failed   └──gateway lost──► Offline
//! ```
//!
//! What the window shows about a proof (`Verification`) is plain checks plus a few fingerprints.
//! Box ids, route tokens and tickets stay in here.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use trishool_attest::{
    CpuVerifier, DstackVerifierHttp, GpuVerifier, NrasClient, OPERATOR_TRUST_LABEL, Trust,
};

use crate::agents::Agents;
use crate::config::{self, Paths};
use crate::engine::{Engine, EngineConfig, Noted, ProvenBox, ProxyError, trust_label};
use crate::secrets::{self, DEFAULT_AGENT, SecretStore};
use crate::types::*;
use crate::usage::{UsageLog, now_ms};

const MODELS_TTL: Duration = Duration::from_secs(300);
const RECENT: usize = 10;

/// One plain-language check in the Privacy verification panel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckView {
    pub title: String,
    pub detail: String,
    /// `Some(true)` passed, `Some(false)` failed, `None` not run.
    pub ok: Option<bool>,
}

/// The Privacy verification panel: the last proof, in plain words, plus fingerprints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Verification {
    pub ok: bool,
    pub checked_at_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub checks: Vec<CheckView>,
    /// Label → value, e.g. "Hardware" → "Intel TDX confidential VM (dstack-tdx) · GPUs: none".
    pub details: Vec<(String, String)>,
    /// Short one-liner for the protection card ("TEE · Intel TDX (dstack-tdx) · GPUs: none").
    pub summary: String,
    /// `false` when the proven box is operator-attested (no TEE).
    #[serde(default)]
    pub tee: bool,
    /// "secure hardware (TEE)" or "operator-attested (proved by operator)"; empty before a proof.
    #[serde(default)]
    pub trust: String,
}

/// One request's receipt panel: the receipt as the box signed it. The app doesn't check it: the
/// Trishool website does, or the customer reading it (VarKrishin, 12 Dec 2026).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReceiptView {
    pub record: UsageRecord,
    /// `Some(false)` when the box was operator-attested (no TEE); None when no box was reached.
    pub tee: Option<bool>,
    /// e.g. "operator-attested (proved by operator)".
    pub trust: Option<String>,
    pub receipt: Option<Value>,
}

const CHECK_TITLES: [(&str, &str); 4] = [
    (
        "Genuine secure hardware",
        "The box's TEE proof is genuine, and it checks out.",
    ),
    (
        "Fresh proof, made for you",
        "It answers a random challenge this app sent just now, so it can't be an old recording.",
    ),
    (
        "Trishool's approved software",
        "It runs exactly the release Trishool published, not a modified copy.",
    ),
    (
        "Your prompts are sealed for it",
        "The sealing key belongs to that proven hardware. Nobody in between, including Trishool, can read your prompts.",
    ),
];

/// Which of the four checks a refusal code belongs to, and the plain reason.
fn refusal_check(code: &str) -> (usize, &'static str) {
    let c = code.strip_prefix("box_proof_refused:").unwrap_or(code);
    match c {
        "bad_nonce" | "report_data_mismatch" => (
            1,
            "The proof didn't answer this app's challenge, so it could be a replay.",
        ),
        "card_expired" => (1, "The hardware's proof has expired."),
        "release_retired" => (
            2,
            "The software it runs is a release Trishool has retired (taken off its published list).",
        ),
        "release_not_published" => (
            2,
            "The software it runs is not on Trishool's published list of releases.",
        ),
        "release_os_mismatch" => (
            2,
            "Its OS measurements (MRTD, RTMR0-2) differ from the ones Trishool published for its release.",
        ),
        "release_os_not_published" => (
            2,
            "Trishool hasn't published the OS measurements (MRTD, RTMR0-2) for its release, so its OS can't be checked.",
        ),
        "wrong_compose" | "wrong_os_image" | "wrong_app_id" | "wrong_key_provider" => (
            2,
            "The software it runs is not a release Trishool published.",
        ),
        "release_not_configured" => (
            2,
            "No approved release is set on this computer, so the software can't be checked.",
        ),
        "card_mismatch" | "card_has_no_e2e_key" => {
            (3, "The sealing key doesn't belong to the proven hardware.")
        }
        "dstack_verifier_unavailable" => (
            0,
            "The hardware checker can't be reached, so nothing could be verified.",
        ),
        "nras_unavailable" => (
            0,
            "NVIDIA's GPU checker can't be reached, so nothing could be verified.",
        ),
        "tee_only" => (
            0,
            "This box has no secure hardware (it is operator-attested), and TEE only is on.",
        ),
        "non_tee_only" => (
            0,
            "This box runs on secure hardware (TEE), and non-TEE only is on, so only operator-attested boxes are used.",
        ),
        "box_trust_unknown" => (
            0,
            "The box trust setting on this computer isn't readable (TRISHOOL_BOX_TRUST must be all, tee_only or non_tee_only, and agree with TRISHOOL_TEE_ONLY), so every box is refused.",
        ),
        "operator_key_unset" | "operator_key_invalid" => (
            0,
            "This box needs a card signed by Trishool (an operator card, or a box card for a box on another KMS), but no valid Trishool operator key is set on this computer to check it.",
        ),
        "operator_card_unavailable" => (
            0,
            "Trishool's operator card for this box can't be reached right now, so the box wasn't used.",
        ),
        "operator_card_not_found" => (
            0,
            "Trishool has no operator card for this box (it is not approved, or no longer), so it wasn't used.",
        ),
        "operator_card_invalid"
        | "operator_card_expired"
        | "operator_card_wrong_box"
        | "box_key_mismatch"
        | "operator_attested_box" => (0, "Trishool's operator card for this box didn't check out."),
        "box_card_needed" | "box_card_not_found" => (
            0,
            "This box gets its keys from another KMS, and Trishool has no card for it (not admitted, or no longer), so it wasn't used.",
        ),
        "box_card_unavailable" => (
            0,
            "Trishool's card for this box can't be reached right now, so the box wasn't used.",
        ),
        "box_card_invalid" | "box_card_expired" | "box_card_wrong_box" | "box_card_mismatch" => (
            0,
            "Trishool's card for this box didn't match what its hardware proved.",
        ),
        "debug_td" => (
            0,
            "The hardware says this box runs in debug mode, so its memory could be read.",
        ),
        "bad_box_signature" => (
            1,
            "The box's signature didn't answer this app's challenge, so it could be a replay.",
        ),
        _ => (0, "The hardware proof didn't check out."),
    }
}

/// The four checks for an operator-attested box (no TEE): the hardware check is not applicable,
/// never "passed".
fn operator_attested_checks() -> Vec<CheckView> {
    let check = |title: &str, detail: &str, ok: Option<bool>| CheckView {
        title: title.into(),
        detail: detail.into(),
        ok,
    };
    vec![
        check(
            CHECK_TITLES[0].0,
            "Not applicable: this box has no secure hardware (TEE). Trishool's operator vouches for it with a signed operator card, checked with the operator key set on this computer.",
            None,
        ),
        check(
            CHECK_TITLES[1].0,
            "The box's own key signed a random challenge this app sent just now, so it can't be an old recording.",
            Some(true),
        ),
        check(
            CHECK_TITLES[2].0,
            "Not proven by hardware: Trishool's operator card says this box was approved to run its build.",
            None,
        ),
        check(
            CHECK_TITLES[3].0,
            "The sealing key is the one this box's operator-approved key signed. The box's operator could read your prompts; Trishool's gateway can't.",
            Some(true),
        ),
    ]
}

fn checks_for(failed: Option<&str>) -> Vec<CheckView> {
    let fail = failed.map(refusal_check);
    CHECK_TITLES
        .iter()
        .enumerate()
        .map(|(i, (t, d))| match fail {
            Some((at, why)) if i == at => CheckView {
                title: (*t).into(),
                detail: format!("{why} Nothing was sent."),
                ok: Some(false),
            },
            Some((at, _)) if i > at => CheckView {
                title: (*t).into(),
                detail: "Not checked: an earlier check failed.".into(),
                ok: None,
            },
            _ => CheckView {
                title: (*t).into(),
                detail: (*d).into(),
                ok: Some(true),
            },
        })
        .collect()
}

fn fingerprint(s: &str) -> String {
    let h = s.trim_start_matches("0x");
    if h.len() > 20 {
        format!("{}…{}", &h[..8], &h[h.len() - 8..])
    } else {
        h.to_owned()
    }
}

fn verification_from(p: &ProvenBox) -> Verification {
    if !p.trust.is_tee() {
        return operator_attested_verification(p);
    }
    let fact = |k: &str| {
        p.facts
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let release = p
        .subject
        .get("release")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| fact("app_id"));
    let key_fp = hex::encode(Sha256::digest(p.e2e_key.as_bytes()));
    // No hardware or firmware line (VarKrishin, 12 and 13 Dec 2026): what the box is made of and
    // its firmware are the platform's verify page's to state; this app checks only that its
    // sealing key belongs to a proven box.
    let mut details = Vec::new();
    if !release.is_empty() {
        details.push(("Software release".into(), format!("{release} · approved")));
    }
    let compose = fact("compose_hash");
    if !compose.is_empty() {
        details.push(("Release fingerprint".into(), fingerprint(&compose)));
    }
    details.push(("Sealing key".into(), fingerprint(&key_fp)));
    Verification {
        ok: true,
        checked_at_ms: p.proven_at_ms,
        valid_until_ms: Some(p.not_after_ms),
        checks: checks_for(None),
        details,
        summary: "TEE · sealing key bound to a proven box".into(),
        tee: true,
        trust: trust_label(p.trust).into(),
    }
}

fn operator_attested_verification(p: &ProvenBox) -> Verification {
    let fact = |k: &str| p.facts.get(k).and_then(Value::as_str).map(str::to_owned);
    let gpus = match (p.gpu_count, fact("gpu_model")) {
        (0, _) => String::new(),
        (1, model) => format!(" · 1 {} GPU", model.unwrap_or_else(|| "NVIDIA".into())),
        (n, model) => format!(" · {n} {} GPUs", model.unwrap_or_else(|| "NVIDIA".into())),
    };
    let key_fp = hex::encode(Sha256::digest(p.e2e_key.as_bytes()));
    let mut details = vec![
        ("Trust".to_owned(), OPERATOR_TRUST_LABEL.to_owned()),
        (
            "Hardware".to_owned(),
            format!("No secure hardware (TEE: no){gpus}"),
        ),
    ];
    if let Some(build) = fact("build") {
        details.push(("Build".into(), format!("{build} · approved by operator")));
    }
    details.push(("Sealing key".into(), fingerprint(&key_fp)));
    Verification {
        ok: true,
        checked_at_ms: p.proven_at_ms,
        valid_until_ms: Some(p.not_after_ms),
        checks: operator_attested_checks(),
        details,
        summary: "Operator-attested (proved by operator)".into(),
        tee: false,
        trust: OPERATOR_TRUST_LABEL.into(),
    }
}

#[derive(Debug, Default)]
struct Status {
    protection: Protection,
    since_ms: Option<u64>,
    problem: Option<Problem>,
    verification: Option<Verification>,
    /// Bumped on every start/stop so a slow start that was cancelled can't flip state later.
    generation: u64,
}

struct Listener {
    addr: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
}

/// A CPU and a GPU checker, used together.
type Checkers = (Arc<dyn CpuVerifier>, Arc<dyn GpuVerifier>);

pub struct Inner {
    paths: Paths,
    settings: RwLock<Settings>,
    pub secrets: SecretStore,
    pub usage: UsageLog,
    agents: Agents,
    status: Mutex<Status>,
    engine: RwLock<Option<Arc<Engine>>>,
    models: Mutex<Option<(Vec<ModelInfo>, Instant)>>,
    client: reqwest::Client,
    gpu: Arc<NrasClient>,
    listener: Mutex<Option<Listener>>,
    changed: tokio::sync::watch::Sender<u64>,
    /// Hardware checkers to use instead of dstack-verifier + NRAS (tests, embedded checkers).
    checkers: RwLock<Option<Checkers>>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn problem(code: &str, plain: impl Into<String>, action: impl Into<String>) -> Problem {
    Problem {
        code: code.into(),
        plain: plain.into(),
        action: action.into(),
    }
}

impl Inner {
    pub fn settings(&self) -> Settings {
        self.settings.read().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn protection(&self) -> Protection {
        lock(&self.status).protection
    }

    /// The code of the problem that keeps protection off, if any (e.g. `key_refused`).
    pub fn problem_code(&self) -> Option<String> {
        lock(&self.status).problem.as_ref().map(|p| p.code.clone())
    }

    pub fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.read().ok().and_then(|e| e.clone())
    }

    /// Tells every window that something it shows has changed.
    pub(crate) fn bump(&self) {
        self.changed.send_modify(|n| *n += 1);
    }

    /// The models the gateway lists for this key (cached 5 minutes).
    pub async fn models(&self, refresh: bool) -> Result<Vec<ModelInfo>, Problem> {
        if !refresh
            && let Some((list, at)) = lock(&self.models).as_ref()
            && at.elapsed() < MODELS_TTL
        {
            return Ok(list.clone());
        }
        let Some(key) = self.secrets.get().api_key else {
            return Err(problem(
                "signed_out",
                "No API key is saved.",
                "Add your API key.",
            ));
        };
        let gateway = self.settings().gateway_url;
        let answer = self
            .client
            .get(format!("{gateway}/v1/models"))
            .bearer_auth(key)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|_| {
                problem(
                    "gateway_unreachable",
                    "Can't reach the Trishool gateway.",
                    "Check your connection; the app retries on its own.",
                )
            })?;
        match answer.status().as_u16() {
            200 => {}
            401 | 403 => {
                return Err(problem(
                    "key_refused",
                    "The gateway refused this API key.",
                    "Add a new key from your Trishool dashboard.",
                ));
            }
            s => {
                return Err(problem(
                    "gateway_error",
                    format!("The gateway answered {s} when listing models."),
                    "Try again in a moment.",
                ));
            }
        }
        let body: Value = answer.json().await.map_err(|_| {
            problem(
                "gateway_error",
                "The gateway's model list was unreadable.",
                "Try again in a moment.",
            )
        })?;
        let list: Vec<ModelInfo> = body
            .get("data")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|m| {
                        let id = m.get("id")?.as_str()?.to_owned();
                        // A model the gateway marks as not sealed is listed but never routed to.
                        let sealed = ["sealed", "e2e"]
                            .iter()
                            .find_map(|k| m.get(*k).and_then(Value::as_bool))
                            .unwrap_or(true);
                        Some(ModelInfo { id, sealed })
                    })
                    .collect()
            })
            .unwrap_or_default();
        *lock(&self.models) = Some((list.clone(), Instant::now()));
        Ok(list)
    }
}

/// The handle the app, CLI and Docker entry point hold. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Service {
    inner: Arc<Inner>,
}

impl Service {
    /// Opens (or creates) everything under `paths`. Doesn't start protection.
    pub fn open(paths: Paths) -> anyhow::Result<Self> {
        Self::open_with(paths, |_| {})
    }

    /// [`Service::open`] with a last change to the settings for this run only (never saved): the
    /// command line's `serve --reseller`. Reseller mode never uses the keychain and keeps usage
    /// in memory only.
    pub fn open_with(mut paths: Paths, tweak: impl FnOnce(&mut Settings)) -> anyhow::Result<Self> {
        paths.ensure()?;
        let mut settings = config::load_settings(&paths)?;
        config::apply_env(&mut settings);
        tweak(&mut settings);
        if settings.reseller {
            paths.keychain = false;
        }
        let secrets = SecretStore::open(&paths)?;
        let usage = if settings.reseller {
            UsageLog::in_memory()
        } else {
            UsageLog::open(&paths.data_dir)
        };
        let agents = Agents::open(&paths.data_dir);
        let client = reqwest::Client::builder()
            .user_agent(concat!("trishool-proxy/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        let gpu = Arc::new(NrasClient::new(
            &settings.nras_url,
            &settings.nras_keys_url,
            client.clone(),
        ));
        let (changed, _) = tokio::sync::watch::channel(0);
        Ok(Self {
            inner: Arc::new(Inner {
                paths,
                settings: RwLock::new(settings),
                secrets,
                usage,
                agents,
                status: Mutex::new(Status::default()),
                engine: RwLock::new(None),
                models: Mutex::new(None),
                client,
                gpu,
                listener: Mutex::new(None),
                changed,
                checkers: RwLock::new(None),
            }),
        })
    }

    /// Uses these hardware checkers instead of dstack-verifier and NRAS from the next start.
    pub fn use_checkers(&self, cpu: Arc<dyn CpuVerifier>, gpu: Arc<dyn GpuVerifier>) {
        if let Ok(mut c) = self.inner.checkers.write() {
            *c = Some((cpu, gpu));
        }
    }

    pub fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    /// Wakes whenever something the window shows has changed.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.changed.subscribe()
    }

    pub fn paths(&self) -> &Paths {
        &self.inner.paths
    }

    // ---- what the window shows ----

    pub fn snapshot(&self) -> Snapshot {
        let i = &self.inner;
        let st = lock(&i.status);
        let settings = i.settings();
        let secrets = i.secrets.get();
        let listening = lock(&i.listener).as_ref().map(|l| l.addr);
        let port = listening.map_or(settings.port, |a| a.port());
        Snapshot {
            version: crate::VERSION.into(),
            protection: st.protection,
            protected_since_ms: st.since_ms,
            problem: st.problem.clone(),
            signed_in: secrets.api_key.is_some(),
            key_hint: secrets.api_key.as_deref().map(secrets::last4),
            gateway_url: settings.gateway_url.clone(),
            local_api: LocalApi {
                url: format!("http://127.0.0.1:{port}"),
                port,
                listening: listening.is_some(),
                network_access: settings.allow_network_access,
            },
            token_hint: secrets
                .tokens
                .get(DEFAULT_AGENT)
                .map(|t| secrets::mask(t))
                .unwrap_or_default(),
            session: i.usage.session(),
            recent: i.usage.list(RECENT, None),
            agents: i.agents.list(),
            // Kept for the CLI's diagnostics; the window never shows boxes.
            boxes: i
                .engine()
                .map(|e| e.proven_boxes().iter().map(ProvenBox::to_view).collect())
                .unwrap_or_default(),
            release_configured: config::release_configured(&settings),
        }
    }

    /// The proof behind the newest request (or Verify again): the box it was sealed to, or why
    /// none could be, at the time it was refused. Before any, a failed start's checks.
    pub fn verification(&self) -> Option<Verification> {
        match self.inner.engine().and_then(|e| e.last_proof()) {
            Some(Noted::Proven(proven)) => return Some(verification_from(&proven)),
            Some(Noted::Refused { code, at_ms }) => {
                let mut v = failed_verification(&code);
                v.checked_at_ms = at_ms;
                return Some(v);
            }
            None => {}
        }
        lock(&self.inner.status).verification.clone()
    }

    /// Proves one box for the first sealed model, as a request would, and sends nothing: what
    /// Verify again and `doctor` show. Needs protection on.
    pub async fn probe(&self) -> Result<Verification, Problem> {
        self.probe_model(None).await
    }

    /// [`Service::probe`] for this model (`doctor --model`), or the first sealed one.
    pub async fn probe_model(&self, model: Option<&str>) -> Result<Verification, Problem> {
        let Some(engine) = self.inner.engine() else {
            return Err(problem(
                "not_protected",
                "Protection is off, so no box was checked.",
                "Turn on protection and try again.",
            ));
        };
        let models = self.inner.models(false).await?;
        let Some(model) = models
            .iter()
            .find(|m| m.sealed && model.is_none_or(|wanted| m.id == wanted))
        else {
            return Err(problem(
                "no_sealed_model",
                "No sealed model is offered, so no box could be checked.",
                "Try again when a sealed model is listed.",
            ));
        };
        let result = engine.probe(&model.id).await;
        self.inner.bump();
        match result {
            Ok(proven) => Ok(verification_from(&proven)),
            Err(e) => Err(from_proxy(&e)),
        }
    }

    // ---- protection ----

    /// Starts the Local API listener (refusing until protected) and, with a key, protection.
    pub async fn serve(&self) -> Result<SocketAddr, Problem> {
        if let Some(l) = lock(&self.inner.listener).as_ref() {
            return Ok(l.addr);
        }
        let (tcp, addr) = crate::server::bind(&self.inner).await?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let app = crate::server::router(self.inner.clone());
        tokio::spawn(async move {
            let _ = axum::serve(tcp, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await;
        });
        *lock(&self.inner.listener) = Some(Listener { addr, stop });
        tracing::info!(%addr, "local API listening");
        self.inner.bump();
        Ok(addr)
    }

    pub fn stop_serving(&self) {
        if let Some(l) = lock(&self.inner.listener).take() {
            let _ = l.stop.send(());
        }
        self.inner.bump();
    }

    fn set(&self, generation: u64, f: impl FnOnce(&mut Status)) -> bool {
        let mut st = lock(&self.inner.status);
        if st.generation != generation {
            return false;
        }
        f(&mut st);
        drop(st);
        self.inner.bump();
        true
    }

    /// Turns protection on: the key works, the gateway answers and the approved release is set.
    /// No box is proven here: every request proves the box it is sealed to just before it is
    /// sent, whatever model it names, so nothing leaves unproven.
    pub async fn start(&self) -> Snapshot {
        let generation = {
            let mut st = lock(&self.inner.status);
            st.generation += 1;
            st.protection = Protection::Starting;
            st.problem = None;
            st.generation
        };
        self.inner.bump();
        let outcome = self.prove_once().await;
        self.set(generation, |st| match outcome {
            Ok(v) => {
                st.protection = Protection::Protected;
                st.since_ms = Some(now_ms());
                st.verification = v;
            }
            Err((p, v)) => {
                st.protection = if p.code == "gateway_unreachable" {
                    Protection::Offline
                } else {
                    Protection::Failed
                };
                st.since_ms = None;
                st.verification = v;
                st.problem = Some(p);
            }
        });
        self.snapshot()
    }

    /// Verify again: forgets every proven box, checks the key and gateway, then proves one box
    /// for a sealed model so the panel shows a fresh result (passed or refused).
    pub async fn verify_again(&self) -> Snapshot {
        if let Some(e) = self.inner.engine() {
            e.forget_all();
        }
        let snap = self.start().await;
        if snap.protection != Protection::Protected {
            return snap;
        }
        let _ = self.probe().await;
        self.snapshot()
    }

    pub fn stop(&self) -> Snapshot {
        {
            let mut st = lock(&self.inner.status);
            st.generation += 1;
            st.protection = Protection::Off;
            st.since_ms = None;
            st.problem = None;
        }
        if let Ok(mut e) = self.inner.engine.write() {
            *e = None;
        }
        self.inner.bump();
        self.snapshot()
    }

    #[allow(clippy::result_large_err)] // private; the error carries the failed checks for the window
    async fn prove_once(&self) -> Result<Option<Verification>, (Problem, Option<Verification>)> {
        let i = &self.inner;
        let settings = i.settings();
        let secrets = i.secrets.get();
        let Some(api_key) = secrets.api_key.clone() else {
            return Err((
                problem("signed_out", "No API key is saved.", "Add your API key."),
                None,
            ));
        };
        if !config::release_configured(&settings) {
            let p = problem(
                "release_not_configured",
                "No Trishool KMS id is set, so a box's keys can't be checked. Nothing is sent.",
                "Reset settings, or set TRISHOOL_ADMISSION_KEY_PROVIDER_ID, and try again.",
            );
            return Err((p, Some(failed_verification("release_not_configured"))));
        }
        let custom = i.checkers.read().ok().and_then(|c| c.clone());
        let (cpu, gpu): (Arc<dyn CpuVerifier>, Arc<dyn GpuVerifier>) = match custom {
            Some(pair) => pair,
            None => {
                let client = verifier_client(&settings, &i.client).map_err(|e| {
                    let p = problem(
                        "verifier_not_allowed",
                        format!("The hardware checker can't be used: {e}"),
                        "Use a checker on this computer, or https with TRISHOOL_E2E_VERIFIER_PIN.",
                    );
                    (p, Some(failed_verification("dstack_verifier_unavailable")))
                })?;
                // A server must not say it is protected while no box could be proven: in
                // reseller mode the verifier has to answer first (any HTTP answer will do).
                if settings.reseller
                    && client
                        .get(&settings.verifier_url)
                        .timeout(Duration::from_secs(5))
                        .send()
                        .await
                        .is_err()
                {
                    let p = problem(
                        "dstack_verifier_unavailable",
                        format!(
                            "The dstack-verifier at {} doesn't answer, so no box can be proven.",
                            settings.verifier_url
                        ),
                        "Start it (the Docker image runs one), or set TRISHOOL_E2E_VERIFIER.",
                    );
                    return Err((p, Some(failed_verification("dstack_verifier_unavailable"))));
                }
                (
                    Arc::new(DstackVerifierHttp::new(&settings.verifier_url, client)),
                    i.gpu.clone(),
                )
            }
        };
        let engine = Engine::new(
            EngineConfig {
                gateway: settings.gateway_url.clone(),
                api_key,
                hint_secret: secrets.cache_salt.clone(),
                prefix_hint: settings.prefix_hint,
                release: settings.release.clone(),
                cpu,
                gpu,
                platform: if settings.platform_url.trim().is_empty() {
                    settings.gateway_url.clone()
                } else {
                    settings
                        .platform_url
                        .trim()
                        .trim_end_matches('/')
                        .to_owned()
                },
                operator_key: Some(crate::types::operator_key_for(
                    &settings.gateway_url,
                    &settings.operator_key,
                ))
                .filter(|k| !k.is_empty()),
                box_trust: crate::types::BoxTrust::parse(&settings.box_trust),
                enforce: !settings.proof_not_enforced,
            },
            i.client.clone(),
        );
        if engine.cfg.box_trust == crate::types::BoxTrust::Unknown {
            let e = ProxyError::new(502, "box_proof_refused:box_trust_unknown");
            return Err((from_proxy(&e), Some(failed_verification(&e.code))));
        }
        // The gateway answers with this key: that is all "on" needs. Which model and which box
        // are each request's business.
        i.models(true).await.map_err(|p| (p, None))?;
        if !engine.cfg.enforce {
            tracing::warn!(
                "PROOF ENFORCEMENT OFF: TESTING ONLY. Boxes that fail their proof are still checked, logged and SENT TO; answers are marked x-trishool-proof: not-enforced:<code>. Unset TRISHOOL_PROOF_ENFORCE for production."
            );
        }
        if let Ok(mut e) = i.engine.write() {
            *e = Some(engine);
        }
        Ok(None)
    }

    // ---- account ----

    /// Saves an API key after the gateway accepts it.
    pub async fn sign_in(&self, api_key: &str) -> Result<Snapshot, Problem> {
        let key = api_key.trim();
        if key.len() < 16 || key.chars().any(char::is_whitespace) {
            return Err(problem(
                "bad_key",
                "That doesn't look like a Trishool API key.",
                "Copy the whole key from your dashboard.",
            ));
        }
        let old = self.inner.secrets.get().api_key;
        self.inner
            .secrets
            .update(|s| s.api_key = Some(key.to_owned()))
            .map_err(|e| {
                problem(
                    "keychain_failed",
                    format!("The key couldn't be saved: {e}"),
                    "Unlock your keychain and try again.",
                )
            })?;
        if let Err(p) = self.inner.models(true).await
            && p.code == "key_refused"
        {
            let _ = self.inner.secrets.update(|s| s.api_key = old);
            return Err(p);
        }
        self.inner.bump();
        Ok(self.snapshot())
    }

    pub fn sign_out(&self) -> anyhow::Result<Snapshot> {
        self.stop();
        self.inner.secrets.update(|s| s.api_key = None)?;
        *lock(&self.inner.models) = None;
        Ok(self.snapshot())
    }

    /// The whole local token, for one agent ("default" when none). Only on request.
    pub fn reveal_token(&self, agent: Option<&str>) -> Option<String> {
        self.inner
            .secrets
            .get()
            .tokens
            .get(agent.unwrap_or(DEFAULT_AGENT))
            .cloned()
    }

    pub fn rotate_token(&self, agent: Option<&str>) -> anyhow::Result<String> {
        let agent = agent.unwrap_or(DEFAULT_AGENT).to_owned();
        let token = secrets::new_token(&agent);
        self.inner.secrets.update(|s| {
            s.tokens.insert(agent.clone(), token.clone());
        })?;
        // A connected agent holds its token in its own settings: write the new one there.
        if agent != DEFAULT_AGENT && self.inner.agents.connected_ids().contains(&agent) {
            let model = self
                .inner
                .agents
                .list()
                .into_iter()
                .find(|a| a.id == agent)
                .and_then(|a| a.model)
                .unwrap_or_default();
            let plan = self.inner.agents.plan(&agent, &self.base_url(), &model)?;
            self.inner
                .agents
                .connect(&agent, &self.base_url(), &model, &token, &plan.revision)?;
        }
        self.inner.bump();
        Ok(token)
    }

    fn base_url(&self) -> String {
        self.snapshot().local_api.url
    }

    // ---- settings ----

    pub fn settings(&self) -> Settings {
        self.inner.settings()
    }

    /// Saves settings. A changed port or network setting restarts the listener.
    pub async fn save_settings(&self, mut next: Settings) -> Result<Snapshot, Problem> {
        // Reseller mode is fixed for the life of the process (command line or environment).
        next.reseller = self.inner.settings().reseller;
        if next.allow_network_access
            && next.client_hosts.is_empty()
            && !next
                .listen_address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return Err(problem(
                "client_hosts_needed",
                "Other devices need an allowed host name.",
                "Add the host names clients will use (for Docker: the container's name).",
            ));
        }
        if let Err(e) = config::check_verifier(&next.verifier_url, &next.verifier_pin) {
            return Err(problem(
                "verifier_not_allowed",
                e.to_string(),
                "Use a checker on this computer (http://localhost…), or https with its key pin.",
            ));
        }
        let before = self.inner.settings();
        config::save_settings(&self.inner.paths, &next).map_err(|e| {
            problem(
                "settings_not_saved",
                format!("Settings couldn't be saved: {e}"),
                "Check the settings folder is writable.",
            )
        })?;
        if let Ok(mut s) = self.inner.settings.write() {
            *s = next.clone();
        }
        let listener_changed = before.port != next.port
            || before.allow_network_access != next.allow_network_access
            || before.listen_address != next.listen_address;
        if listener_changed && lock(&self.inner.listener).is_some() {
            self.stop_serving();
            self.serve().await?;
        }
        let proof_changed = before.gateway_url != next.gateway_url
            || before.release != next.release
            || before.verifier_url != next.verifier_url
            || before.verifier_pin != next.verifier_pin
            || before.operator_key != next.operator_key
            || before.platform_url != next.platform_url
            || before.box_trust != next.box_trust;
        if proof_changed && self.inner.protection() != Protection::Off {
            self.start().await;
        }
        self.inner.bump();
        Ok(self.snapshot())
    }

    pub async fn reset_settings(&self) -> Result<Snapshot, Problem> {
        self.stop();
        for id in self.inner.agents.connected_ids() {
            let _ = self.inner.agents.disconnect(&id);
        }
        self.save_settings(Settings::default()).await
    }

    // ---- models, usage, receipts ----

    pub async fn models(&self, refresh: bool) -> Result<Vec<ModelInfo>, Problem> {
        self.inner.models(refresh).await
    }

    pub fn usage(&self, limit: usize, before_ms: Option<u64>) -> Vec<UsageRecord> {
        self.inner.usage.list(limit, before_ms)
    }

    pub fn receipt(&self, id: &str) -> Option<ReceiptView> {
        let record = self
            .inner
            .usage
            .list(usize::MAX, None)
            .into_iter()
            .find(|r| r.id == id || r.receipt_id.as_deref() == Some(id))?;
        let kept = self.inner.usage.receipt(&record.id);
        let receipt = kept
            .as_ref()
            .and_then(|k| k.get("receipt").cloned())
            .filter(|v| !v.is_null());
        let trust = match record.trust.as_deref() {
            Some("operator_attested") => Some(Trust::OperatorAttested),
            Some("tee") => Some(Trust::Tee),
            _ => None,
        };
        Some(ReceiptView {
            tee: trust.map(Trust::is_tee),
            trust: trust.map(|t| trust_label(t).to_owned()),
            record,
            receipt,
        })
    }

    pub fn export_usage(&self, path: &Path, format: &str) -> anyhow::Result<()> {
        self.inner.usage.export(path, format)
    }

    pub fn clear_usage(&self) -> std::io::Result<()> {
        let r = self.inner.usage.clear();
        self.inner.bump();
        r
    }

    // ---- agents ----

    pub fn agents(&self) -> Vec<AgentInfo> {
        self.inner.agents.list()
    }

    pub async fn default_model(&self) -> Option<String> {
        self.inner
            .models(false)
            .await
            .ok()?
            .into_iter()
            .find(|m| m.sealed)
            .map(|m| m.id)
    }

    pub fn plan_agent(&self, id: &str, model: &str) -> anyhow::Result<AgentPlan> {
        self.inner.agents.plan(id, &self.base_url(), model)
    }

    /// Connects an agent with its own token. `revision` must match the plan shown.
    pub fn connect_agent(&self, id: &str, model: &str, revision: &str) -> anyhow::Result<Snapshot> {
        let token = match self.inner.secrets.get().tokens.get(id) {
            Some(t) => t.clone(),
            None => {
                let t = secrets::new_token(id);
                self.inner.secrets.update(|s| {
                    s.tokens.insert(id.to_owned(), t.clone());
                })?;
                t
            }
        };
        self.inner
            .agents
            .connect(id, &self.base_url(), model, &token, revision)?;
        self.inner.bump();
        Ok(self.snapshot())
    }

    pub fn disconnect_agent(&self, id: &str) -> anyhow::Result<Snapshot> {
        self.inner.agents.disconnect(id)?;
        // Its token stops working too.
        self.inner.secrets.update(|s| {
            s.tokens.remove(id);
        })?;
        self.inner.bump();
        Ok(self.snapshot())
    }

    /// Where diagnostics and exports go by default.
    pub fn downloads_dir() -> PathBuf {
        directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(Path::to_path_buf))
            .unwrap_or_else(std::env::temp_dir)
    }
}

fn from_proxy(e: &ProxyError) -> Problem {
    let code = e.code.as_str();
    if code == "upstream_unreachable" {
        return problem(
            "gateway_unreachable",
            "Can't reach the Trishool gateway. Requests are held, never sent unprotected.",
            "Check your connection; the app retries on its own.",
        );
    }
    if code == "box_proof_refused:box_trust_unknown" {
        let (_, why) = refusal_check(code);
        return problem(
            "box_trust_unknown",
            format!("{why} Nothing was sent."),
            "Set TRISHOOL_BOX_TRUST to all, tee_only or non_tee_only (remove TRISHOOL_TEE_ONLY or make it agree), then restart the app.",
        );
    }
    if code.starts_with("box_proof_refused")
        || code == "card_has_no_e2e_key"
        || code == "box_sent_no_card"
    {
        let (_, why) = refusal_check(code);
        return problem(
            "verification_failed",
            format!("{why} Nothing was sent."),
            "The app retries on its own, or press Try again.",
        );
    }
    problem(code, crate::server::plain(code), "Try again in a moment.")
}

/// The client for the dstack verifier: pinned to its key whenever a pin is set and the URL is
/// https; the shared client otherwise (only allowed on this machine, see
/// [`config::check_verifier`]). Checked again here so no path reaches an unpinned remote.
fn verifier_client(s: &Settings, shared: &reqwest::Client) -> anyhow::Result<reqwest::Client> {
    config::check_verifier(&s.verifier_url, &s.verifier_pin)?;
    let https = s
        .verifier_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https:");
    if https && !s.verifier_pin.trim().is_empty() {
        crate::verifier_pin::pinned_client(crate::verifier_pin::parse_pin(&s.verifier_pin)?)
    } else {
        Ok(shared.clone())
    }
}

fn failed_verification(code: &str) -> Verification {
    Verification {
        ok: false,
        checked_at_ms: now_ms(),
        valid_until_ms: None,
        checks: checks_for(Some(code)),
        details: vec![],
        summary: String::new(),
        tee: false,
        trust: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reseller_profile_is_for_this_run_only_and_keeps_nothing_per_request() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::single(dir.path().to_path_buf());
        let svc = Service::open_with(paths.clone(), |s| s.reseller = true).unwrap();
        assert!(svc.settings().reseller);
        // Never the keychain: the owner-only file, even though these paths would allow one.
        assert_eq!(svc.inner.secrets.backend(), crate::secrets::Backend::File);
        assert!(dir.path().join("credentials.json").exists());
        svc.inner.usage.record(crate::types::UsageRecord {
            id: "req-1".into(),
            at_ms: 1,
            agent: "default".into(),
            model: "m".into(),
            box_id: String::new(),
            stream: false,
            prompt_tokens: 3,
            completion_tokens: 4,
            latency_ms: 1,
            status: "ok".into(),
            error_code: None,
            trust: None,
            receipt_id: None,
        });
        assert!(!dir.path().join("usage.jsonl").exists());
        assert_eq!(svc.snapshot().session.prompt_tokens, 3);
        // It is never saved: the settings file reads back without it.
        config::save_settings(&paths, &svc.settings()).unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert!(!text.contains("reseller"), "{text}");
        let isolated = Paths::isolated(dir.path().to_path_buf());
        assert!(!Service::open(isolated).unwrap().settings().reseller);
    }

    fn tee_box(variant: &str, gpus: usize) -> ProvenBox {
        let gpus_fact = if gpus == 0 {
            serde_json::json!("none")
        } else {
            serde_json::json!(gpus)
        };
        ProvenBox {
            server_id: "srv-1234".into(),
            model: "m".into(),
            e2e_key: "k".into(),
            not_after_ms: 1,
            gpu_count: gpus,
            subject: serde_json::json!({}),
            facts: serde_json::json!({
                "tee_variant": variant, "cpu_tee": variant, "gpus": gpus_fact,
                "tee": true, "trust": "tee",
            }),
            proven_at_ms: 1,
            trust: Trust::Tee,
            not_enforced: None,
        }
    }

    // VarKrishin, 12 Dec 2026: the proxy shows no hardware line. It checks only that the key it
    // seals to belongs to a proven box; hardware facts are for the platform's verify page.
    #[test]
    fn a_tee_box_view_states_no_hardware() {
        for (variant, gpus) in [("dstack-tdx", 0), ("dstack-gcp-tdx", 8)] {
            let p = tee_box(variant, gpus);

            let v = verification_from(&p);

            assert_eq!(v.summary, "TEE · sealing key bound to a proven box");
            assert!(v.details.iter().all(|(k, _)| k != "Hardware"), "{variant}");
            let shown = serde_json::to_string(&(&v.details, &v.checks, &p.to_view())).unwrap();
            for word in ["GPU", "NVIDIA", "H100", "hardware\":", "cpu_tee"] {
                assert!(!shown.contains(word), "{variant}: {word} in {shown}");
            }
        }
    }

    #[test]
    fn the_verifier_client_is_pinned_or_local_never_open() {
        let shared = reqwest::Client::new();
        let with = |url: &str, pin: &str| Settings {
            verifier_url: url.into(),
            verifier_pin: pin.into(),
            ..Settings::default()
        };
        assert!(verifier_client(&with("http://localhost:8080", ""), &shared).is_ok());
        assert!(verifier_client(&with("https://v.example.com", &"ab".repeat(32)), &shared).is_ok());
        for (url, pin) in [
            ("https://v.example.com", ""),
            ("http://v.example.com", ""),
            (
                "http://v.example.com",
                "abababababababababababababababababababababababababababababababab",
            ),
        ] {
            assert!(
                verifier_client(&with(url, pin), &shared).is_err(),
                "{url} {pin}"
            );
        }
    }

    // The proxy only proxies (VarKrishin, 13 Dec 2026): it never states or judges firmware.
    #[test]
    fn the_panel_has_no_firmware_row_or_check() {
        let mut p = tee_box("dstack-tdx", 0);
        p.facts["compose_hash"] = serde_json::json!("ab".repeat(32));
        let v = verification_from(&p);
        let refused = checks_for(Some("box_proof_refused:tcb_out_of_date"));

        for checks in [
            &v.checks,
            &checks_for(None),
            &refused,
            &operator_attested_checks(),
        ] {
            assert_eq!(checks.len(), 4);
            let shown = serde_json::to_string(checks).unwrap().to_lowercase();
            for word in ["firmware", "security patches", "tcb"] {
                assert!(!shown.contains(word), "{word} in {shown}");
            }
        }
        let rows = serde_json::to_string(&v.details).unwrap().to_lowercase();
        for word in ["firmware", "tcb", "up to date"] {
            assert!(!rows.contains(word), "{word} in {rows}");
        }
        assert!(v.details.iter().any(|(k, _)| k == "Sealing key"));
    }

    #[test]
    fn a_debug_box_is_refused_under_genuine_hardware_in_plain_words() {
        let c = checks_for(Some("box_proof_refused:debug_td"));

        assert_eq!(c[0].ok, Some(false));
        assert!(c[0].detail.contains("debug mode"), "{}", c[0].detail);
        assert!(c[0].detail.contains("Nothing was sent"), "{}", c[0].detail);
    }

    #[test]
    fn refusals_point_at_the_right_plain_check() {
        let c = checks_for(Some("box_proof_refused:wrong_compose"));
        assert_eq!(
            c.iter().map(|c| c.ok).collect::<Vec<_>>(),
            [Some(true), Some(true), Some(false), None]
        );
        let c = checks_for(Some("box_proof_refused:card_mismatch"));
        assert_eq!(c[3].ok, Some(false));
        assert!(checks_for(None).iter().all(|c| c.ok == Some(true)));
    }

    #[test]
    fn operator_attested_refusals_point_at_a_plain_check() {
        for code in [
            "tee_only",
            "non_tee_only",
            "box_trust_unknown",
            "operator_key_unset",
            "operator_card_invalid",
            "operator_card_expired",
            "operator_card_wrong_box",
            "box_key_mismatch",
        ] {
            let c = checks_for(Some(&format!("box_proof_refused:{code}")));
            assert_eq!(c[0].ok, Some(false), "{code}");
        }
        let c = checks_for(Some("box_proof_refused:bad_box_signature"));
        assert_eq!(c[1].ok, Some(false));
        // An operator-attested box never shows the hardware or software check as passed.
        let s = operator_attested_checks();
        assert_eq!(s[0].ok, None);
        assert_eq!(s[2].ok, None);
    }

    #[test]
    fn each_box_trust_refusal_has_its_own_plain_copy() {
        let (_, tee) = refusal_check("box_proof_refused:tee_only");
        let (_, non_tee) = refusal_check("box_proof_refused:non_tee_only");
        let (_, unknown) = refusal_check("box_proof_refused:box_trust_unknown");
        assert!(tee.contains("TEE only"), "{tee}");
        assert!(non_tee.contains("non-TEE only"), "{non_tee}");
        assert!(unknown.contains("box trust"), "{unknown}");
        let generic = refusal_check("box_proof_refused:something_new").1;
        for why in [tee, non_tee, unknown] {
            assert_ne!(why, generic);
        }
        let p = from_proxy(&ProxyError::new(502, "box_proof_refused:box_trust_unknown"));
        assert_eq!(p.code, "box_trust_unknown");
        assert!(p.plain.contains("Nothing was sent"), "{}", p.plain);
        assert!(p.action.contains("TRISHOOL_BOX_TRUST"), "{}", p.action);
        let p = from_proxy(&ProxyError::new(502, "box_proof_refused:non_tee_only"));
        assert_eq!(p.code, "verification_failed");
        assert!(p.plain.contains("non-TEE only"), "{}", p.plain);
    }

    #[test]
    fn fingerprints_are_short() {
        assert_eq!(
            fingerprint("0xa3f9c07d1e2b4c5800112233445e1c90d2"),
            "a3f9c07d…5e1c90d2"
        );
    }
}
