//! Port of the platform's `test_customer_proof.py`: a customer's proof from one box, checked
//! the way a customer would. The binding comes from box protocol v1's locked `aci` vector;
//! dstack-verifier and NRAS are faked at their boundary.

use std::sync::Mutex;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use trishool_attest::{
    ApprovedRelease, BoxCard, BoxFut, CpuVerifier, GpuVerifier, Refused, Trust, Verdict, binding,
    check, not_after_ms, statement,
};

fn aci() -> Value {
    let text = include_str!("../../../vectors/box_protocol_v1.json");
    let all: Value = serde_json::from_str(text).expect("vector json");
    all["aci"].clone()
}

fn s(v: &Value, key: &str) -> String {
    v[key].as_str().expect("string field").to_string()
}

fn card() -> Vec<u8> {
    s(&aci(), "card").into_bytes()
}

fn now_ms() -> u64 {
    aci()["now_ms"].as_u64().expect("now_ms")
}

const OS_IMAGE: &str = "5aa762ee7cddc62174c13e1081d56f7ab2a9aebc513973a1d63b3775fda250ec";

fn release() -> ApprovedRelease {
    ApprovedRelease {
        os_image_hash: OS_IMAGE.into(),
        compose_hashes: vec!["c0".repeat(32)],
        app_id: "a1".repeat(20),
        key_provider_id: "ee".repeat(33),
        tee_variants: vec![],
    }
}

fn gpu_evidence() -> Value {
    json!([{"arch": "HOPPER", "certificate": "c", "evidence": "e"}])
}

fn result_with(changes: &[(&str, Value)]) -> Value {
    let bundle = json!({
        "vendor": "nvidia",
        "format": "nvidia-nvattest-collect-evidence-json-v1",
        "evidence": hex::encode(serde_json::to_vec(&gpu_evidence()).expect("json")),
    });
    let mut answer = json!({
        "attestation": json!({"attestation": attestation_with(vec![])}).to_string(),
        "info": json!({"app_id": release().app_id}).to_string(),
        "gpu": json!({"bundles": [bundle]}).to_string(),
        "keyset_digest": s(&aci(), "keyset_digest"),
    });
    for (key, value) in changes {
        answer[*key] = value.clone();
    }
    answer
}

fn result() -> Value {
    result_with(&[])
}

struct FakeCpu {
    details: Value,
    seen: Mutex<Vec<String>>,
}

impl FakeCpu {
    fn with(changes: &[(&str, Value)]) -> Self {
        let mut details = json!({
            "quote_verified": true,
            "event_log_verified": true,
            "os_image_hash_verified": true,
            "tee_variant": "dstack-gcp-tdx",
            "report_data": s(&aci(), "report_data"),
            "tcb_status": "UpToDate",
            "key_provider": {"name": "kms", "id": release().key_provider_id},
            "app_info": {
                "app_id": release().app_id,
                "compose_hash": "c0".repeat(32),
                "os_image_hash": OS_IMAGE,
            },
        });
        for (key, value) in changes {
            details[*key] = value.clone();
        }
        Self {
            details,
            seen: Mutex::new(vec![]),
        }
    }
    fn honest() -> Self {
        Self::with(&[])
    }
}

impl CpuVerifier for FakeCpu {
    fn verify<'a>(&'a self, attestation_hex: &'a str) -> BoxFut<'a, Result<Value, Refused>> {
        self.seen
            .lock()
            .expect("lock")
            .push(attestation_hex.to_string());
        let answer = json!({"is_valid": true, "details": self.details});
        Box::pin(async move { Ok(answer) })
    }
}

struct DownCpu;

impl CpuVerifier for DownCpu {
    fn verify<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<Value, Refused>> {
        Box::pin(async { Err(Refused::new("dstack_verifier_unavailable")) })
    }
}

struct FakeGpu {
    passed: bool,
    seen: Mutex<Vec<(Vec<Value>, String)>>,
}

impl FakeGpu {
    fn new(passed: bool) -> Self {
        Self {
            passed,
            seen: Mutex::new(vec![]),
        }
    }
}

impl GpuVerifier for FakeGpu {
    fn verify<'a>(
        &'a self,
        evidences: &'a [Value],
        nonce_hex: &'a str,
    ) -> BoxFut<'a, Result<Vec<Value>, Refused>> {
        self.seen
            .lock()
            .expect("lock")
            .push((evidences.to_vec(), nonce_hex.to_string()));
        let measres = if self.passed { "success" } else { "fail" };
        let claims = vec![json!({
            "measres": measres,
            "x-nvidia-gpu-attestation-report-nonce-match": true,
            "hwmodel": "GH100 A01 GSP BROM",
        })];
        Box::pin(async move { Ok(claims) })
    }
}

struct Case {
    answer: Value,
    card: Option<Vec<u8>>,
    cpu: FakeCpu,
    gpu: FakeGpu,
    nonce: String,
    release: ApprovedRelease,
    box_card: Option<BoxCard>,
    now_ms: u64,
}

impl Case {
    fn new() -> Self {
        Self {
            answer: result(),
            card: Some(card()),
            cpu: FakeCpu::honest(),
            gpu: FakeGpu::new(true),
            nonce: s(&aci(), "nonce"),
            release: release(),
            box_card: None,
            now_ms: now_ms(),
        }
    }
    async fn run(&self) -> Result<Verdict, Refused> {
        check(
            &self.answer,
            &self.nonce,
            self.card.as_deref(),
            &self.release,
            self.box_card.as_ref(),
            &self.cpu,
            &self.gpu,
            self.now_ms,
        )
        .await
    }
    async fn refused(&self) -> String {
        match self.run().await {
            Ok(_) => panic!("expected a refusal"),
            Err(refused) => refused.code,
        }
    }
}

#[test]
fn the_statement_and_binding_match_the_locked_vector() {
    let aci = aci();
    let bytes = statement(&s(&aci, "keyset_digest"), &s(&aci, "nonce"));

    assert_eq!(
        String::from_utf8(bytes.clone()).expect("utf8"),
        s(&aci, "statement")
    );
    assert_eq!(hex::encode(binding(&bytes)), s(&aci, "gpu_nonce"));
    let mut report = binding(&bytes).to_vec();
    report.extend([0u8; 32]);
    assert_eq!(hex::encode(report), s(&aci, "report_data"));
}

#[test]
fn the_keyset_digest_is_the_cards_sha256() {
    let aci = aci();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(card())));
    assert_eq!(digest, s(&aci, "keyset_digest"));
}

#[test]
fn the_statement_escapes_like_python_json_dumps_without_ascii_escaping() {
    // json.dumps(..., ensure_ascii=False): quotes, backslashes and control characters are
    // escaped; everything else, non-ASCII included, is written as it is.
    let bytes = statement("a\"b\\c\n\u{1}é\u{2028}", "n");
    assert_eq!(
        String::from_utf8(bytes).expect("utf8"),
        "{\"keyset_digest\":\"a\\\"b\\\\c\\n\\u0001é\u{2028}\",\"nonce\":\"n\",\"purpose\":\"aci.report_data.v1\"}"
    );
}

#[tokio::test]
async fn an_honest_proof_passes_and_gives_the_cards_keys() {
    let case = Case::new();
    let aci = aci();

    let verdict = case.run().await.expect("passes");

    assert_eq!(
        verdict.e2e_key.as_deref(),
        Some(s(&aci, "e2e_key").as_str())
    );
    assert_eq!(
        verdict.receipt_key.as_deref(),
        Some(s(&aci, "receipt_key").as_str())
    );
    assert_eq!(verdict.subject["replica"], aci["replica"]);
    assert_eq!(verdict.gpu_count, 1);
    assert_eq!(verdict.tcb_status.as_deref(), Some("UpToDate"));
    assert_eq!(
        *case.cpu.seen.lock().expect("lock"),
        vec![attestation_with(vec![])]
    );
    let gpu_seen = case.gpu.seen.lock().expect("lock").clone();
    let evidences = gpu_evidence().as_array().expect("list").clone();
    assert_eq!(gpu_seen, vec![(evidences, s(&aci, "gpu_nonce"))]);
}

#[tokio::test]
async fn the_verdict_carries_facts_for_the_ui_and_no_keys() {
    let verdict = Case::new().run().await.expect("passes");
    let facts = &verdict.facts;
    let aci = aci();

    assert_eq!(facts["os_image_hash"], json!(OS_IMAGE));
    assert_eq!(facts["compose_hash"], json!("c0".repeat(32)));
    assert_eq!(facts["app_id"], json!("a1".repeat(20)));
    assert_eq!(facts["key_provider_id"], json!("ee".repeat(33)));
    assert_eq!(facts["tee_variant"], json!("dstack-gcp-tdx"));
    assert_eq!(facts["tcb_status"], json!("UpToDate"));
    assert_eq!(facts["keyset_digest"], aci["keyset_digest"]);
    assert_eq!(facts["release"], aci["release"]);
    assert_eq!(facts["model_release_id"], aci["model_release_id"]);
    assert_eq!(facts["gpu_count"], json!(1));
    assert_eq!(facts["gpu_proof"], json!("nras"));
    let text = facts.to_string();
    assert!(!text.contains(&s(&aci, "e2e_key")));
    assert!(!text.contains(&s(&aci, "receipt_key")));
}

#[tokio::test]
async fn without_the_card_the_proof_still_checks_but_gives_no_keys() {
    let mut case = Case::new();
    case.card = None;

    let verdict = case.run().await.expect("passes");

    assert_eq!(verdict.e2e_key, None);
    assert_eq!(verdict.not_after_ms, None);
    assert_eq!(verdict.subject, json!({}));
}

type Edit = Box<dyn FnOnce(&mut Case)>;

async fn code_with(edit: impl FnOnce(&mut Case)) -> String {
    let mut case = Case::new();
    edit(&mut case);
    case.refused().await
}

#[tokio::test]
async fn every_refusal() {
    let card_text = s(&aci(), "card");
    let cases: Vec<(Edit, &str)> = vec![
        (
            Box::new(|c| {
                c.answer = result_with(&[(
                    "keyset_digest",
                    json!(format!("sha256:{}", "00".repeat(32))),
                )])
            }),
            "card_mismatch",
        ),
        (
            Box::new(move |c| c.card = Some(card_text.replace("r42", "r43").into_bytes())),
            "card_mismatch",
        ),
        (
            Box::new(|c| c.nonce = "11".repeat(32)),
            "report_data_mismatch",
        ),
        (Box::new(|c| c.nonce = "00".repeat(32)), "bad_nonce"),
        (Box::new(|c| c.nonce = "AB".repeat(32)), "bad_nonce"),
        (Box::new(|c| c.nonce = "ab".repeat(31)), "bad_nonce"),
        (
            Box::new(|c| c.nonce = format!("{}\n", "ab".repeat(32))),
            "bad_nonce",
        ),
        (
            Box::new(|c| c.answer = result_with(&[("attestation", json!("not json"))])),
            "bad_result",
        ),
        (
            Box::new(|c| {
                c.answer = result_with(&[("gpu", json!(json!({"bundles": []}).to_string()))])
            }),
            "bad_result",
        ),
        (
            Box::new(|c| c.answer = json!({"error": "busy"})),
            "bad_result",
        ),
        (
            Box::new(|c| c.answer = json!("not an object")),
            "bad_result",
        ),
        (
            Box::new(|c| c.answer = result_with(&[("info", json!(5))])),
            "bad_result",
        ),
        (
            Box::new(|c| {
                c.answer =
                    result_with(&[("attestation", json!(json!({"attestation": ""}).to_string()))])
            }),
            "bad_result",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("quote_verified", json!(false))])),
            "cpu_proof_invalid",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("event_log_verified", json!(1))])),
            "cpu_proof_invalid",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("tee_variant", json!("dstack-nitro-enclave"))])),
            "wrong_tee",
        ),
        (
            Box::new(|c| {
                c.cpu = FakeCpu::with(&[("key_provider", json!({"name": "tpm", "id": ""}))])
            }),
            "wrong_key_provider",
        ),
        (
            Box::new(|c| {
                c.cpu = FakeCpu::with(&[(
                    "key_provider",
                    json!({"name": "kms", "id": "ff".repeat(33)}),
                )])
            }),
            "box_card_needed",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("key_provider", json!(null))])),
            "wrong_key_provider",
        ),
        (
            Box::new(|c| {
                c.cpu = FakeCpu::with(&[(
                    "app_info",
                    json!({"app_id": "a1".repeat(20), "compose_hash": "c1".repeat(32), "os_image_hash": OS_IMAGE}),
                )])
            }),
            "wrong_compose",
        ),
        (
            Box::new(|c| {
                c.cpu = FakeCpu::with(&[(
                    "app_info",
                    json!({"app_id": "a1".repeat(20), "compose_hash": "c0".repeat(32), "os_image_hash": "00".repeat(32)}),
                )])
            }),
            "wrong_os_image",
        ),
        (
            Box::new(|c| {
                c.cpu = FakeCpu::with(&[(
                    "app_info",
                    json!({"app_id": "a2".repeat(20), "compose_hash": "c0".repeat(32), "os_image_hash": OS_IMAGE}),
                )])
            }),
            "wrong_app_id",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("app_info", json!("x"))])),
            "bad_evidence",
        ),
        (
            Box::new(|c| c.cpu = FakeCpu::with(&[("report_data", json!("00".repeat(64)))])),
            "report_data_mismatch",
        ),
        (
            Box::new(|c| c.gpu = FakeGpu::new(false)),
            "gpu_proof_invalid",
        ),
    ];
    for (index, (edit, code)) in cases.into_iter().enumerate() {
        assert_eq!(code_with(edit).await, code, "case {index}");
    }
}

#[tokio::test]
async fn hex_is_compared_without_case_or_0x() {
    let mut case = Case::new();
    case.cpu = FakeCpu::with(&[(
        "app_info",
        json!({
            "app_id": format!("0x{}", "A1".repeat(20)),
            "compose_hash": "C0".repeat(32),
            "os_image_hash": OS_IMAGE.to_uppercase(),
        }),
    )]);
    case.release.compose_hashes = vec![format!("0x{}", "c0".repeat(32))];
    case.answer = result_with(&[(
        "attestation",
        json!(
            json!({"attestation": format!("0x{}", attestation_with(vec![]).to_uppercase())})
                .to_string()
        ),
    )]);

    case.run().await.expect("passes");
    assert_eq!(
        *case.cpu.seen.lock().expect("lock"),
        vec![attestation_with(vec![])]
    );
}

#[tokio::test]
async fn a_box_reporting_out_of_date_firmware_is_not_refused() {
    // The proxy only proxies (VarKrishin, 13 Dec 2026): firmware status is the platform's verify
    // page's to judge, never a reason for the proxy to refuse a box.
    for status in ["OutOfDate", "OutOfDateConfigurationNeeded", "Revoked"] {
        let mut case = Case::new();
        case.cpu = FakeCpu::with(&[("tcb_status", json!(status))]);
        let verdict = case.run().await.expect("firmware status never refuses");
        assert_eq!(verdict.tcb_status.as_deref(), Some(status), "{status}");
    }
}

#[tokio::test]
async fn empty_release_lists_mean_any_tdx_host() {
    for variant in ["dstack-gcp-tdx", "dstack-tdx", "dstack-acme-tdx"] {
        let mut case = Case::new();
        case.cpu = FakeCpu::with(&[("tee_variant", json!(variant))]);
        let verdict = case.run().await.expect("any TDX host passes");
        assert_eq!(verdict.facts["cpu_tee"], json!(variant));
    }
}

#[tokio::test]
async fn without_a_release_list_a_variant_that_is_not_tdx_is_refused() {
    for variant in [
        json!("dstack-nitro-enclave"),
        json!(""),
        json!("tdx-ish"),
        Value::Null,
    ] {
        let mut case = Case::new();
        case.cpu = FakeCpu::with(&[("tee_variant", variant.clone())]);
        assert_eq!(case.refused().await, "wrong_tee", "{variant}");
    }
}

#[tokio::test]
async fn a_release_that_lists_tee_variants_is_honoured() {
    let mut case = Case::new();
    case.release.tee_variants = vec!["dstack-gcp-tdx".into()];
    case.cpu = FakeCpu::with(&[("tee_variant", json!("dstack-tdx"))]);
    assert_eq!(case.refused().await, "wrong_tee");

    case.release.tee_variants = vec!["dstack-tdx".into()];
    case.run().await.expect("the listed host passes");
}

#[tokio::test]
async fn an_unavailable_checker_is_a_refusal_with_its_code() {
    let case = Case::new();
    let refused = check(
        &case.answer,
        &case.nonce,
        case.card.as_deref(),
        &case.release,
        None,
        &DownCpu,
        &case.gpu,
        case.now_ms,
    )
    .await
    .expect_err("refused");
    assert_eq!(refused.code, "dstack_verifier_unavailable");
}

#[tokio::test]
async fn an_expired_card_is_refused() {
    let mut case = Case::new();
    case.now_ms = aci()["not_after"].as_u64().expect("not_after");

    assert_eq!(case.refused().await, "card_expired");
}

#[tokio::test]
async fn a_card_whose_not_after_is_not_an_integer_is_a_mismatch() {
    let card = br#"{"not_after":"soon"}"#.to_vec();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&card)));
    let mut case = Case::new();
    case.answer = result_with(&[("keyset_digest", json!(digest))]);
    case.card = Some(card);

    assert_eq!(case.refused().await, "card_mismatch");
}

#[test]
fn a_cards_not_after_is_read_in_seconds_or_ms() {
    // Phala ACI writes not_after in seconds; box images before 7 Dec 2026 wrote ms.
    assert_eq!(not_after_ms(1_800_000_000), 1_800_000_000_000);
    assert_eq!(not_after_ms(1_800_000_000_000), 1_800_000_000_000);
}

#[tokio::test]
async fn the_verdict_says_when_the_card_expires() {
    let verdict = Case::new().run().await.expect("passes");
    let not_after = aci()["not_after"].as_i64().expect("not_after");

    assert_eq!(verdict.not_after_ms, Some(not_after_ms(not_after) as u64));
}

// A box built after 7 Dec 2026 sends `gpu` as "": its GPUs are proven by dstack's boot record
// inside the `attestation` body, checked against the measured RTMR3 event.

fn boot_claim() -> Value {
    json!({
        "hwmodel": "GH100 A01 GSP BROM",
        "eat_nonce": "11".repeat(32),
        "measres": "success",
        "x-nvidia-gpu-attestation-report-nonce-match": true,
        "x-nvidia-gpu-attestation-report-signature-verified": true,
        "x-nvidia-gpu-attestation-report-cert-chain-fwid-match": true,
        "x-nvidia-gpu-arch-check": true,
    })
}

fn boot_record() -> Vec<u8> {
    serde_json::to_vec(&json!({"result_code": 0, "claims": [boot_claim()]})).expect("json")
}

fn boot_event(measured: &[u8]) -> Value {
    json!({
        "version": 3,
        "provider": "nvidia",
        "devices": 1,
        "cc_mode": "on",
        "devtools": false,
        "dbgstat": "disabled",
        "secboot": true,
        "evidence_sha256": hex::encode(Sha256::digest(measured)),
    })
}

/// A TDX quote with just the fields the proxy reads: version, TEE type (TDX), the TD's
/// attributes (bit 0: debug) and report_data. `version` 4 or 5 (5 adds a 6-byte body header).
fn tdx_quote(version: u16, report_data: &[u8], debug: bool) -> Vec<u8> {
    let body = if version == 5 { 54 } else { 48 };
    let mut quote = vec![0u8; body + 584];
    quote[0..2].copy_from_slice(&version.to_le_bytes());
    quote[4..8].copy_from_slice(&0x81u32.to_le_bytes());
    if version == 5 {
        quote[48..50].copy_from_slice(&2u16.to_le_bytes());
        quote[50..54].copy_from_slice(&584u32.to_le_bytes());
    }
    quote[body + 120] = u8::from(debug);
    quote[body + 520..body + 584].copy_from_slice(report_data);
    quote
}

/// The aci vector's report_data (binding, then 32 zero bytes).
fn aci_report_data() -> Vec<u8> {
    hex::decode(s(&aci(), "report_data")).expect("hex")
}

/// A quote as rmp_serde writes a Vec<u8>: a list of byte values.
fn quote_list(quote: &[u8]) -> rmpv::Value {
    rmpv::Value::Array(quote.iter().map(|b| rmpv::Value::from(*b)).collect())
}

/// dstack's VersionedAttestation as MessagePack, with these RTMR3 runtime events and an honest
/// TDX quote for the aci vector's nonce.
fn attestation_with(events: Vec<rmpv::Value>) -> String {
    attestation_full(quote_list(&tdx_quote(4, &aci_report_data(), false)), events)
}

fn attestation_full(quote: rmpv::Value, events: Vec<rmpv::Value>) -> String {
    use rmpv::Value as M;
    let m =
        |pairs: Vec<(&str, M)>| M::Map(pairs.into_iter().map(|(k, v)| (M::from(k), v)).collect());
    let doc = m(vec![
        ("version", M::from(1)),
        (
            "platform",
            m(vec![
                ("kind", M::from("gcp-tdx")),
                ("data", m(vec![("quote", quote)])),
            ]),
        ),
        (
            "stack",
            m(vec![
                ("kind", M::from("dstack")),
                ("data", m(vec![("runtime_events", M::Array(events))])),
            ]),
        ),
    ]);
    let mut out = vec![];
    rmpv::encode::write_value(&mut out, &doc).expect("msgpack");
    hex::encode(out)
}

fn gpu_event(payload: rmpv::Value) -> rmpv::Value {
    rmpv::Value::Map(vec![
        (
            rmpv::Value::from("event"),
            rmpv::Value::from("gpu-attestation"),
        ),
        (rmpv::Value::from("payload"), payload),
    ])
}

fn event_bin(event: &Value) -> rmpv::Value {
    rmpv::Value::Binary(serde_json::to_vec(event).expect("json"))
}

fn boot_answer(attestation: String, sent: &[u8]) -> Value {
    let bundle = json!({
        "vendor": "nvidia",
        "format": "nvidia-nvattest-boottime-json-v1",
        "evidence": hex::encode(sent),
    });
    let body = json!({"attestation": attestation, "boottime_gpu_evidence": [bundle]});
    result_with(&[("attestation", json!(body.to_string())), ("gpu", json!(""))])
}

fn boot_result(measured: &[u8], sent: &[u8]) -> Value {
    boot_answer(
        attestation_with(vec![gpu_event(event_bin(&boot_event(measured)))]),
        sent,
    )
}

/// The same CPU answer, with the attestation the fake CPU was given (the boot path reads it).
fn boot_case(answer: Value) -> Case {
    let mut case = Case::new();
    case.answer = answer;
    case
}

#[tokio::test]
async fn a_proof_with_the_boot_record_passes_without_nras() {
    let record = boot_record();
    let case = boot_case(boot_result(&record, &record));

    let verdict = case.run().await.expect("passes");

    assert_eq!(verdict.gpu_count, 1);
    assert!(verdict.e2e_key.is_some());
    assert!(case.gpu.seen.lock().expect("lock").is_empty());
    assert_eq!(verdict.facts["gpu_proof"], json!("boot_record"));
}

#[tokio::test]
async fn the_measured_event_may_be_text_or_a_list_of_byte_values() {
    let record = boot_record();
    let text = serde_json::to_string(&boot_event(&record)).expect("json");
    let as_str = rmpv::Value::from(text.as_str());
    let as_list = rmpv::Value::Array(text.bytes().map(rmpv::Value::from).collect());
    for payload in [as_str, as_list] {
        let case = boot_case(boot_answer(
            attestation_with(vec![gpu_event(payload)]),
            &record,
        ));
        case.run().await.expect("passes");
    }
}

#[tokio::test]
async fn the_boot_record_may_be_sent_as_base64() {
    use base64::Engine;
    let record = boot_record();
    let mut answer = boot_result(&record, &record);
    let mut body: Value =
        serde_json::from_str(answer["attestation"].as_str().expect("str")).expect("json");
    body["boottime_gpu_evidence"][0]["evidence"] =
        json!(base64::engine::general_purpose::STANDARD.encode(&record));
    answer["attestation"] = json!(body.to_string());

    boot_case(answer).run().await.expect("passes");
}

#[tokio::test]
async fn a_boot_record_that_is_not_the_measured_one_is_refused() {
    let record = boot_record();
    let swapped = String::from_utf8(record.clone())
        .expect("utf8")
        .replace("GH100", "GH200");

    let code = boot_case(boot_result(&record, swapped.as_bytes()))
        .refused()
        .await;

    assert_eq!(code, "gpu_record_not_measured");
}

#[tokio::test]
async fn an_empty_gpu_without_a_boot_record_is_refused() {
    let record = boot_record();
    let mut answer = boot_result(&record, &record);
    let mut body: Value =
        serde_json::from_str(answer["attestation"].as_str().expect("str")).expect("json");
    body.as_object_mut()
        .expect("object")
        .remove("boottime_gpu_evidence");
    answer["attestation"] = json!(body.to_string());

    assert_eq!(boot_case(answer).refused().await, "gpu_proof_missing");
}

#[tokio::test]
async fn boot_record_refusals() {
    let record = boot_record();
    let one_event = |event: Value| attestation_with(vec![gpu_event(event_bin(&event))]);
    let with_event = |name: &str, value: Value| {
        let mut event = boot_event(&record);
        event[name] = value;
        boot_answer(one_event(event), &record)
    };
    let two_claims =
        serde_json::to_vec(&json!({"claims": [boot_claim(), boot_claim()]})).expect("json");
    let mut failed = boot_claim();
    failed["x-nvidia-gpu-arch-check"] = json!(false);
    let failed_record = serde_json::to_vec(&json!({"claims": [failed]})).expect("json");
    let mut other_nonce = boot_claim();
    other_nonce["eat_nonce"] = json!("22".repeat(32));
    let mixed = serde_json::to_vec(&json!({"claims": [boot_claim(), other_nonce]})).expect("json");
    let mut two_device_event = boot_event(&mixed);
    two_device_event["devices"] = json!(2);
    let not_json = b"not json".to_vec();

    let cases: Vec<(Value, &str)> = vec![
        (with_event("cc_mode", json!("off")), "gpu_proof_invalid"),
        (with_event("devtools", json!(true)), "gpu_proof_invalid"),
        (with_event("dbgstat", json!("enabled")), "gpu_proof_invalid"),
        (with_event("secboot", json!(false)), "gpu_proof_invalid"),
        (with_event("provider", json!("amd")), "gpu_proof_invalid"),
        (with_event("devices", json!(2)), "gpu_count_mismatch"),
        (
            boot_answer(one_event(boot_event(&two_claims)), &two_claims),
            "gpu_count_mismatch",
        ),
        (
            boot_answer(one_event(boot_event(&failed_record)), &failed_record),
            "gpu_proof_invalid",
        ),
        (
            boot_answer(one_event(two_device_event), &mixed),
            "gpu_proof_invalid",
        ),
        (
            boot_answer(one_event(boot_event(&not_json)), &not_json),
            "bad_evidence",
        ),
        (
            boot_answer(attestation_with(vec![]), &record),
            "gpu_record_not_measured",
        ),
        (
            boot_answer(
                attestation_with(vec![
                    gpu_event(event_bin(&boot_event(&record))),
                    gpu_event(event_bin(&boot_event(&record))),
                ]),
                &record,
            ),
            "gpu_record_not_measured",
        ),
        (
            boot_answer(
                attestation_with(vec![gpu_event(rmpv::Value::from("not json"))]),
                &record,
            ),
            "gpu_record_not_measured",
        ),
        (
            boot_answer(attestation_with(vec![gpu_event(rmpv::Value::Nil)]), &record),
            "gpu_record_not_measured",
        ),
        (
            boot_answer(
                attestation_with(vec![gpu_event(rmpv::Value::from("[1]"))]),
                &record,
            ),
            "bad_evidence",
        ),
        (boot_answer("zz".into(), &record), "quote_not_attested"),
        (
            boot_answer(format!("{}00", attestation_with(vec![])), &record),
            "quote_not_attested",
        ),
        (boot_answer(attestation_with(vec![]), b""), "bad_evidence"),
    ];
    for (index, (answer, code)) in cases.into_iter().enumerate() {
        assert_eq!(boot_case(answer).refused().await, code, "case {index}");
    }
}

#[tokio::test]
async fn a_boot_bundle_of_the_wrong_format_is_missing() {
    let record = boot_record();
    let mut answer = boot_result(&record, &record);
    let mut body: Value =
        serde_json::from_str(answer["attestation"].as_str().expect("str")).expect("json");
    body["boottime_gpu_evidence"][0]["format"] = json!("other");
    answer["attestation"] = json!(body.to_string());

    assert_eq!(boot_case(answer).refused().await, "gpu_proof_missing");
}

// The four facts every verdict states plainly: the CPU TEE, the GPUs (or none), TEE or not, and
// how the box earned trust. A box with no GPU passes and says so; GPUs that are there must pass.

/// A CPU-only box: `gpu` is "", no boot record, and no `gpu-attestation` event measured.
fn cpu_only_answer(boot_field: Option<Value>) -> Value {
    let mut body = json!({"attestation": attestation_with(vec![])});
    if let Some(field) = boot_field {
        body["boottime_gpu_evidence"] = field;
    }
    result_with(&[("attestation", json!(body.to_string())), ("gpu", json!(""))])
}

#[tokio::test]
async fn google_tdx_with_a_gpu_states_its_four_facts() {
    let record = boot_record();
    let verdict = boot_case(boot_result(&record, &record))
        .run()
        .await
        .expect("passes");

    assert_eq!(verdict.facts["cpu_tee"], json!("dstack-gcp-tdx"));
    assert_eq!(verdict.facts["gpus"], json!(1));
    assert_eq!(verdict.facts["tee"], json!(true));
    assert_eq!(verdict.facts["trust"], json!("tee"));
}

#[tokio::test]
async fn a_phala_tdx_cpu_only_box_passes_with_no_gpus() {
    for boot_field in [None, Some(Value::Null), Some(json!([]))] {
        let mut case = boot_case(cpu_only_answer(boot_field.clone()));
        case.cpu = FakeCpu::with(&[("tee_variant", json!("dstack-tdx"))]);

        let verdict = case.run().await.expect("a CPU-only box passes");

        assert_eq!(verdict.gpu_count, 0, "{boot_field:?}");
        assert!(verdict.e2e_key.is_some());
        assert_eq!(verdict.facts["cpu_tee"], json!("dstack-tdx"));
        assert_eq!(verdict.facts["gpus"], json!("none"));
        assert_eq!(verdict.facts["gpu_proof"], json!("none"));
        assert_eq!(verdict.facts["tee"], json!(true));
        assert!(case.gpu.seen.lock().expect("lock").is_empty());
    }
}

#[tokio::test]
async fn an_unknown_vendors_tdx_cpu_only_box_passes() {
    let mut case = boot_case(cpu_only_answer(None));
    case.cpu = FakeCpu::with(&[("tee_variant", json!("dstack-acme-tdx"))]);

    let verdict = case.run().await.expect("any TDX host passes");

    assert_eq!(verdict.facts["cpu_tee"], json!("dstack-acme-tdx"));
    assert_eq!(verdict.facts["gpus"], json!("none"));
}

#[tokio::test]
async fn a_box_whose_measured_boot_saw_gpus_but_sends_no_proof_is_refused() {
    let record = boot_record();
    let measured = attestation_with(vec![gpu_event(event_bin(&boot_event(&record)))]);
    for boot_field in [None, Some(Value::Null), Some(json!([]))] {
        let mut body = json!({"attestation": measured});
        if let Some(field) = boot_field {
            body["boottime_gpu_evidence"] = field;
        }
        let answer = result_with(&[("attestation", json!(body.to_string())), ("gpu", json!(""))]);

        assert_eq!(boot_case(answer).refused().await, "gpu_proof_missing");
    }
}

#[tokio::test]
async fn a_cpu_only_claim_needs_a_readable_attestation() {
    let body = json!({"attestation": "zz"});
    let answer = result_with(&[("attestation", json!(body.to_string())), ("gpu", json!(""))]);

    assert_eq!(boot_case(answer).refused().await, "quote_not_attested");
}

#[tokio::test]
async fn a_failing_gpu_claim_is_still_refused() {
    let mut failed = boot_claim();
    failed["measres"] = json!("fail");
    let record = serde_json::to_vec(&json!({"claims": [failed]})).expect("json");
    assert_eq!(
        boot_case(boot_result(&record, &record)).refused().await,
        "gpu_proof_invalid"
    );

    let mut case = Case::new();
    case.gpu = FakeGpu::new(false);
    assert_eq!(case.refused().await, "gpu_proof_invalid");
}

#[tokio::test]
async fn nras_evidence_that_gives_no_claims_is_refused() {
    struct NoClaims;
    impl GpuVerifier for NoClaims {
        fn verify<'a>(
            &'a self,
            _: &'a [Value],
            _: &'a str,
        ) -> BoxFut<'a, Result<Vec<Value>, Refused>> {
            Box::pin(async { Ok(vec![]) })
        }
    }
    let case = Case::new();
    let refused = check(
        &case.answer,
        &case.nonce,
        case.card.as_deref(),
        &case.release,
        None,
        &case.cpu,
        &NoClaims,
        case.now_ms,
    )
    .await
    .expect_err("no claims from GPU evidence is a refusal");

    assert_eq!(refused.code, "gpu_proof_invalid");
}

// A debug TD's memory can be read by its host, so the proxy reads the TD attributes from the
// quote inside the attestation dstack-verifier checked (dstack-verifier doesn't read them), and
// that quote must carry this request's report_data.

fn answer_with_quote(quote: rmpv::Value) -> Value {
    let body = json!({"attestation": attestation_full(quote, vec![])});
    result_with(&[("attestation", json!(body.to_string())), ("gpu", json!(""))])
}

#[tokio::test]
async fn a_debug_td_is_refused_on_every_path() {
    let debug = quote_list(&tdx_quote(4, &aci_report_data(), true));
    let record = boot_record();
    let measured = gpu_event(event_bin(&boot_event(&record)));
    let mut boot = boot_answer(attestation_full(debug.clone(), vec![measured]), &record);
    let mut nras = result();
    nras["attestation"] =
        json!(json!({"attestation": attestation_full(debug.clone(), vec![])}).to_string());
    let cpu_only = answer_with_quote(debug);

    for (name, answer) in [
        ("boot", &mut boot),
        ("nras", &mut nras),
        ("cpu-only", &mut cpu_only.clone()),
    ] {
        assert_eq!(
            boot_case(answer.clone()).refused().await,
            "debug_td",
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_version_5_quote_is_read_at_its_own_offsets() {
    let honest = quote_list(&tdx_quote(5, &aci_report_data(), false));
    boot_case(answer_with_quote(honest))
        .run()
        .await
        .expect("v5 passes");

    let debug = quote_list(&tdx_quote(5, &aci_report_data(), true));
    assert_eq!(
        boot_case(answer_with_quote(debug)).refused().await,
        "debug_td"
    );
}

#[tokio::test]
async fn the_quote_may_be_bytes_or_a_list_of_byte_values() {
    let bytes = rmpv::Value::Binary(tdx_quote(4, &aci_report_data(), false));
    boot_case(answer_with_quote(bytes))
        .run()
        .await
        .expect("bytes pass");
}

#[tokio::test]
async fn a_quote_for_another_request_is_refused() {
    let other = quote_list(&tdx_quote(4, &[7u8; 64], false));

    assert_eq!(
        boot_case(answer_with_quote(other)).refused().await,
        "report_data_mismatch"
    );
}

#[tokio::test]
async fn a_quote_that_is_missing_short_not_tdx_or_unknown_is_refused() {
    let mut not_tdx = tdx_quote(4, &aci_report_data(), false);
    not_tdx[4..8].copy_from_slice(&0u32.to_le_bytes());
    let mut v3 = tdx_quote(4, &aci_report_data(), false);
    v3[0..2].copy_from_slice(&3u16.to_le_bytes());
    let short = tdx_quote(4, &aci_report_data(), false)[..600].to_vec();
    let cases = [
        quote_list(&[]),
        quote_list(&short),
        quote_list(&not_tdx),
        quote_list(&v3),
        rmpv::Value::from("not a quote"),
        rmpv::Value::Array(vec![rmpv::Value::from(256)]),
    ];

    for quote in cases {
        assert_eq!(
            boot_case(answer_with_quote(quote.clone())).refused().await,
            "quote_not_attested",
            "{quote}"
        );
    }
}

/// A box on another KMS (Phala's): what the platform's card for it says, matching the case.
fn phala_box(card_changes: impl FnOnce(&mut BoxCard)) -> Case {
    use base64::Engine as _;
    use sha2::Digest as _;
    let phala_kms = "ab".repeat(33);
    let e2e_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s(&aci(), "e2e_key"))
        .expect("e2e key");
    let mut card = BoxCard {
        server_id: "srv".into(),
        profile: "phala".into(),
        compose_hash: "c0".repeat(32),
        os_image_hash: OS_IMAGE.into(),
        key_provider_id: phala_kms.clone(),
        e2e_key_sha256: hex::encode(sha2::Sha256::digest(e2e_raw)),
        not_after_ms: now_ms() + 60_000,
    };
    card_changes(&mut card);
    let mut case = Case::new();
    case.cpu = FakeCpu::with(&[("key_provider", json!({"name": "kms", "id": phala_kms}))]);
    case.box_card = Some(card);
    case
}

#[tokio::test]
async fn a_box_on_another_kms_passes_with_the_platforms_card_for_what_was_measured() {
    let case = phala_box(|_| {});

    let verdict = case.run().await.expect("passes");

    assert_eq!(verdict.trust, Trust::Tee);
}

#[tokio::test]
async fn a_box_on_another_kms_is_refused_when_its_card_names_anything_else() {
    let cases: [fn(&mut BoxCard); 4] = [
        |c| c.compose_hash = "c1".repeat(32),
        |c| c.os_image_hash = "00".repeat(32),
        |c| c.key_provider_id = "ee".repeat(33),
        |c| c.e2e_key_sha256 = "5e".repeat(32),
    ];
    for (n, change) in cases.into_iter().enumerate() {
        let case = phala_box(change);

        let refused = case.run().await.expect_err("refused");

        assert_eq!(refused.code, "box_card_mismatch", "case {n}");
    }
}

#[tokio::test]
async fn a_box_on_another_kms_is_trusted_only_until_the_platforms_card_ends() {
    let box_card_ends = now_ms() + 60_000;
    let case = phala_box(|c| c.not_after_ms = box_card_ends);
    let keyset_ends = not_after_ms(aci()["not_after"].as_i64().expect("not_after")) as u64;
    assert!(
        keyset_ends > box_card_ends,
        "the vector's keyset card outlives the box card"
    );

    let verdict = case.run().await.expect("passes");

    assert_eq!(verdict.not_after_ms, Some(box_card_ends));
}

#[tokio::test]
async fn a_box_card_that_outlives_the_keyset_card_does_not_extend_trust() {
    let keyset_ends = not_after_ms(aci()["not_after"].as_i64().expect("not_after")) as u64;
    let case = phala_box(|c| c.not_after_ms = keyset_ends + 3_600_000);

    let verdict = case.run().await.expect("passes");

    assert_eq!(verdict.not_after_ms, Some(keyset_ends));
}
