//! Sealing a request so only one proven box can read it, and opening its answer.
//!
//! The scheme is Chutes' end-to-end scheme, exactly (box protocol v1):
//!
//! ```text
//! request:  (shared, ct) = ML-KEM-768.Encaps(box e2e_key)
//!           key  = HKDF-SHA256(ikm=shared, salt=ct[0..16], info="e2e-req-v1", 32 bytes)
//!           blob = ct (1088) ‖ nonce (12, random) ‖ ChaCha20-Poly1305(key, nonce, gzip(json))
//! answer:   one {"e2e": b64(ct ‖ nonce ‖ sealed)}, info "e2e-resp-v1", to our one-time key
//! stream:   {"e2e_init": b64(ct)} → key with info "e2e-stream-v1"; then {"e2e": b64(nonce ‖
//!           sealed)} per piece, nonce = 12-byte big-endian counter 0,1,2…; last piece "[DONE]"
//! v1.2:     a stream body with "e2e_delta": true gets delta pieces too: 0xff ‖ compact JSON of
//!           {"delta": {content, reasoning_content, reasoning, tool_calls}, "finish_reason"?};
//!           any piece not starting with 0xff is token text, so an older box's stream still opens
//! ```
//!
//! A fresh ML-KEM key pair is made per request; its public half rides inside the sealed body as
//! `e2e_response_pk`, so the answer can only be opened here. Anything that doesn't open, or a
//! piece out of order, is a [`SealedError`]: never a partial answer.

use std::io::{Read, Write};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use flate2::Compression;
use flate2::write::GzEncoder;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport, KeyInit};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Seed};
use serde_json::{Map, Value};
use sha2::Sha256;

use crate::pyjson;

pub const CT_BYTES: usize = 1088;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const PATH: &str = "/v1/chat/completions";
pub const DONE: &str = "[DONE]";
/// v1.2: the sealed body member that asks a streamed answer for delta pieces.
pub const DELTA_FIELD: &str = "e2e_delta";
/// v1.2: a delta piece's first byte. UTF-8 text never has it, so text pieces stay as they were.
pub const DELTA_MARK: u8 = 0xff;
const REQUEST_INFO: &[u8] = b"e2e-req-v1";
const ANSWER_INFO: &[u8] = b"e2e-resp-v1";
const STREAM_INFO: &[u8] = b"e2e-stream-v1";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SealedError(pub String);

fn err(text: &str) -> SealedError {
    SealedError(text.to_owned())
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    // The OS random source never fails on supported platforms; if it does we must not seal.
    if getrandom::fill(&mut out).is_err() {
        panic!("the operating system's random source failed");
    }
    out
}

/// The box's key from its card: unpadded base64url of the ML-KEM-768 public key.
pub fn card_key(e2e_key: &str) -> Result<EncapsulationKey, SealedError> {
    let raw = URL_SAFE_NO_PAD
        .decode(e2e_key.trim_end_matches('='))
        .map_err(|_| err("the card's e2e_key is not an ML-KEM-768 public key"))?;
    let key = raw
        .as_slice()
        .try_into()
        .map_err(|_| err("the card's e2e_key is not an ML-KEM-768 public key"))?;
    EncapsulationKey::new(key)
        .map_err(|_| err("the card's e2e_key is not an ML-KEM-768 public key"))
}

pub fn encode_card_key(key: &EncapsulationKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes().as_slice())
}

fn cipher(shared: &[u8], ct: &[u8], info: &[u8]) -> ChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(&ct[..16]), shared);
    let mut key = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(info, &mut key);
    ChaCha20Poly1305::new((&key).into())
}

fn b64(text: Option<&Value>) -> Result<Vec<u8>, SealedError> {
    let text = text
        .and_then(Value::as_str)
        .ok_or_else(|| err("expected base64 text"))?;
    STANDARD
        .decode(text)
        .map_err(|_| err("expected base64 text"))
}

fn open(cipher: &ChaCha20Poly1305, nonce: &[u8], sealed: &[u8]) -> Result<Vec<u8>, SealedError> {
    cipher
        .decrypt(Nonce::from_slice(nonce), sealed)
        .map_err(|_| err("the answer does not open"))
}

fn decaps(key: &DecapsulationKey, ct: &[u8]) -> Result<Vec<u8>, SealedError> {
    let ct: Ciphertext = ct
        .try_into()
        .map_err(|_| err("not an ML-KEM-768 ciphertext"))?;
    Ok(key.decapsulate(&ct).to_vec())
}

/// The customer's one-time ML-KEM-768 pair for one request.
pub struct ResponseKey(DecapsulationKey);

impl std::fmt::Debug for ResponseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResponseKey(…)")
    }
}

impl ResponseKey {
    pub fn generate() -> Self {
        Self::from_seed(random::<64>())
    }

    /// From a 64-byte FIPS 203 seed (d ‖ z), as Python's `from_seed_bytes`.
    pub fn from_seed(seed: [u8; 64]) -> Self {
        let seed: Seed = seed.into();
        Self(DecapsulationKey::new(&seed))
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }
}

/// A sealed request: the blob and clear headers to send, plus what's needed to open the answer.
#[derive(Debug)]
pub struct SealedRequest {
    pub blob: Vec<u8>,
    /// `{model, max_tokens, body_bytes, stream, path}`: what the hub needs, in clear. No
    /// `max_tokens` when the client set none: the gateway sets its default.
    pub headers: Value,
    /// The exact JSON bytes sealed (before gzip), for the receipt's request hash.
    pub plaintext: Vec<u8>,
    response: ResponseKey,
}

impl SealedRequest {
    pub fn blob_b64(&self) -> String {
        STANDARD.encode(&self.blob)
    }

    pub fn response_public_bytes(&self) -> Vec<u8> {
        self.response.public_bytes()
    }

    /// The one sealed event of a whole answer: gzipped JSON.
    pub fn open_answer(&self, event: &Value) -> Result<Value, SealedError> {
        let raw = b64(event.get("e2e"))?;
        if raw.len() < CT_BYTES + NONCE_BYTES + TAG_BYTES {
            return Err(err("the answer is too short"));
        }
        let (ct, rest) = raw.split_at(CT_BYTES);
        let (nonce, sealed) = rest.split_at(NONCE_BYTES);
        let shared = decaps(&self.response.0, ct)?;
        let compressed = open(&cipher(&shared, ct, ANSWER_INFO), nonce, sealed)?;
        let mut text = Vec::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_end(&mut text)
            .map_err(|_| err("the answer is not gzipped JSON"))?;
        serde_json::from_slice(&text).map_err(|_| err("the answer is not gzipped JSON"))
    }

    pub fn stream_opener(&self) -> StreamOpener<'_> {
        StreamOpener {
            key: &self.response,
            cipher: None,
            next: 0,
            done: false,
            usage: None,
        }
    }
}

/// One opened stream piece.
#[derive(Debug, Clone, PartialEq)]
pub enum Opened {
    /// Token text (every piece of a v1 stream).
    Text(String),
    /// A v1.2 delta piece: `{"delta": {...}, "finish_reason"?: "..."}`.
    Delta(Map<String, Value>),
}

/// A piece's plaintext as text, or as a v1.2 delta piece when it starts with [`DELTA_MARK`].
pub fn read_piece(plain: Vec<u8>) -> Result<Opened, SealedError> {
    if plain.first() == Some(&DELTA_MARK) {
        return match serde_json::from_slice::<Value>(&plain[1..]) {
            Ok(Value::Object(piece)) if piece.get("delta").is_some_and(Value::is_object) => {
                Ok(Opened::Delta(piece))
            }
            _ => Err(err("a delta piece is not a delta object")),
        };
    }
    String::from_utf8(plain)
        .map(Opened::Text)
        .map_err(|_| err("a sealed piece is not UTF-8"))
}

/// Feed it each event of a streamed answer; it returns each opened piece.
pub struct StreamOpener<'a> {
    key: &'a ResponseKey,
    cipher: Option<ChaCha20Poly1305>,
    next: u64,
    pub done: bool,
    pub usage: Option<Value>,
}

impl StreamOpener<'_> {
    pub fn feed(&mut self, event: &Value) -> Result<Option<Opened>, SealedError> {
        if self.done {
            return Err(err("an event after [DONE]"));
        }
        if let Some(init) = event.get("e2e_init") {
            if self.cipher.is_some() {
                return Err(err("a second e2e_init"));
            }
            let ct = b64(Some(init))?;
            if ct.len() != CT_BYTES {
                return Err(err("e2e_init is not an ML-KEM-768 ciphertext"));
            }
            let shared = decaps(&self.key.0, &ct)?;
            self.cipher = Some(cipher(&shared, &ct, STREAM_INFO));
            return Ok(None);
        }
        if event.get("usage").is_some() && event.get("e2e").is_none() {
            self.usage = event.get("usage").cloned();
            return Ok(None);
        }
        let Some(cipher) = &self.cipher else {
            return Err(err("a sealed piece before e2e_init"));
        };
        let raw = b64(event.get("e2e"))?;
        if raw.len() < NONCE_BYTES + TAG_BYTES {
            return Err(err("a sealed piece is too short"));
        }
        let (nonce, sealed) = raw.split_at(NONCE_BYTES);
        let mut expected = [0u8; NONCE_BYTES];
        expected[4..].copy_from_slice(&self.next.to_be_bytes());
        if nonce != expected {
            return Err(SealedError(format!(
                "piece {} missing or out of order",
                self.next
            )));
        }
        let piece = read_piece(open(cipher, nonce, sealed)?)?;
        self.next += 1;
        if piece == Opened::Text(DONE.into()) {
            self.done = true;
            return Ok(None);
        }
        Ok(Some(piece))
    }
}

/// The JSON sealed: the OpenAI body plus our response key (and cache salt), Python-sorted.
fn plaintext(body: &Map<String, Value>, response_key: &[u8], cache_salt: Option<&str>) -> Vec<u8> {
    let mut sealed = body.clone();
    sealed.insert(
        "e2e_response_pk".into(),
        Value::String(STANDARD.encode(response_key)),
    );
    if let Some(salt) = cache_salt {
        sealed.insert("cache_salt".into(), Value::String(salt.to_owned()));
    }
    pyjson::dumps(&Value::Object(sealed), pyjson::SEALED).into_bytes()
}

/// Seals `body` (an OpenAI chat body) to the box's card key.
pub fn seal_request(
    e2e_key: &str,
    body: &Map<String, Value>,
) -> Result<SealedRequest, SealedError> {
    seal_with(
        e2e_key,
        body,
        None,
        ResponseKey::generate(),
        random::<32>(),
        random::<NONCE_BYTES>(),
    )
}

/// [`seal_request`] with every random input given: for test vectors only.
pub fn seal_with(
    e2e_key: &str,
    body: &Map<String, Value>,
    cache_salt: Option<&str>,
    response: ResponseKey,
    encaps_m: [u8; 32],
    nonce: [u8; NONCE_BYTES],
) -> Result<SealedRequest, SealedError> {
    let limit = body
        .get("max_tokens")
        .or_else(|| body.get("max_completion_tokens"));
    let max_tokens = limit.map(Value::as_i64);
    let (Some(model), None | Some(Some(_))) =
        (body.get("model").and_then(Value::as_str), max_tokens)
    else {
        return Err(err(
            "a sealed body needs a model, and max_tokens (if set) must be a whole number",
        ));
    };
    let plain = plaintext(body, &response.public_bytes(), cache_salt);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&plain).map_err(|_| err("gzip failed"))?;
    // flate2 writes mtime 0 and no file name, as Python's gzip.compress(mtime=0).
    let compressed = gz.finish().map_err(|_| err("gzip failed"))?;
    let m: B32 = encaps_m.into();
    let (ct, shared) = card_key(e2e_key)?.encapsulate_deterministic(&m);
    let sealed = cipher(&shared, &ct, REQUEST_INFO)
        .encrypt(Nonce::from_slice(&nonce), compressed.as_slice())
        .map_err(|_| err("sealing failed"))?;
    let mut blob = Vec::with_capacity(CT_BYTES + NONCE_BYTES + sealed.len());
    blob.extend_from_slice(&ct);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&sealed);
    // The client's own limit, or none: the gateway then picks the default (the proxy adds none).
    let mut headers = serde_json::json!({
        "model": model,
        "body_bytes": plain.len(),
        "stream": body.get("stream") == Some(&Value::Bool(true)),
        "path": PATH,
    });
    if let Some(Some(max_tokens)) = max_tokens {
        headers["max_tokens"] = Value::from(max_tokens);
    }
    Ok(SealedRequest {
        blob,
        headers,
        plaintext: plain,
        response,
    })
}

/// Test-side helpers: a box that opens requests and seals answers, so the whole path is tested
/// without a network. Mirrors the platform's `tests/support/sealed_box.py`.
pub mod testbox {
    use super::*;

    pub struct TestBox(pub DecapsulationKey);

    impl TestBox {
        pub fn from_seed(seed: [u8; 64]) -> Self {
            let seed: Seed = seed.into();
            Self(DecapsulationKey::new(&seed))
        }

        pub fn e2e_key(&self) -> String {
            encode_card_key(self.0.encapsulation_key())
        }

        /// Opens a request blob to its JSON bytes.
        pub fn open_request(&self, blob: &[u8]) -> Result<Vec<u8>, SealedError> {
            let (ct, rest) = blob.split_at(CT_BYTES);
            let (nonce, sealed) = rest.split_at(NONCE_BYTES);
            let shared = decaps(&self.0, ct)?;
            let gz = open(&cipher(&shared, ct, REQUEST_INFO), nonce, sealed)?;
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(gz.as_slice())
                .read_to_end(&mut out)
                .map_err(|_| err("not gzip"))?;
            Ok(out)
        }

        fn response_key(plaintext: &[u8]) -> Result<EncapsulationKey, SealedError> {
            let body: Value = serde_json::from_slice(plaintext).map_err(|_| err("bad body"))?;
            let pk = b64(body.get("e2e_response_pk"))?;
            let key = pk
                .as_slice()
                .try_into()
                .map_err(|_| err("bad response key"))?;
            EncapsulationKey::new(key).map_err(|_| err("bad response key"))
        }

        /// Seals a whole answer to the customer's key in `plaintext`.
        pub fn seal_answer(plaintext: &[u8], answer: &Value) -> Result<Value, SealedError> {
            let key = Self::response_key(plaintext)?;
            let (ct, shared) = key.encapsulate_deterministic(&random::<32>().into());
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(answer.to_string().as_bytes())
                .map_err(|_| err("gzip"))?;
            let compressed = gz.finish().map_err(|_| err("gzip"))?;
            let nonce = random::<NONCE_BYTES>();
            let sealed = cipher(&shared, &ct, ANSWER_INFO)
                .encrypt(Nonce::from_slice(&nonce), compressed.as_slice())
                .map_err(|_| err("seal"))?;
            let mut raw = ct.to_vec();
            raw.extend_from_slice(&nonce);
            raw.extend_from_slice(&sealed);
            Ok(serde_json::json!({ "e2e": STANDARD.encode(raw) }))
        }

        /// Seals a stream: `e2e_init`, one event per piece, then `[DONE]`.
        pub fn seal_stream(plaintext: &[u8], pieces: &[&str]) -> Result<Vec<Value>, SealedError> {
            let raw: Vec<Vec<u8>> = pieces.iter().map(|p| p.as_bytes().to_vec()).collect();
            Self::seal_stream_raw(plaintext, &raw)
        }

        /// A v1.2 delta piece's plaintext: `0xff` then the compact JSON of `piece`.
        pub fn delta_piece(piece: &Value) -> Vec<u8> {
            let mut out = vec![DELTA_MARK];
            out.extend_from_slice(piece.to_string().as_bytes());
            out
        }

        /// [`Self::seal_stream`] with each piece's plaintext bytes given (text or delta pieces).
        pub fn seal_stream_raw(
            plaintext: &[u8],
            pieces: &[Vec<u8>],
        ) -> Result<Vec<Value>, SealedError> {
            let key = Self::response_key(plaintext)?;
            let (ct, shared) = key.encapsulate_deterministic(&random::<32>().into());
            let c = cipher(&shared, &ct, STREAM_INFO);
            let mut events = vec![serde_json::json!({ "e2e_init": STANDARD.encode(ct) })];
            let done = DONE.as_bytes().to_vec();
            for (i, piece) in pieces.iter().chain([&done]).enumerate() {
                let mut nonce = [0u8; NONCE_BYTES];
                nonce[4..].copy_from_slice(&(i as u64).to_be_bytes());
                let sealed = c
                    .encrypt(Nonce::from_slice(&nonce), piece.as_slice())
                    .map_err(|_| err("seal"))?;
                let mut raw = nonce.to_vec();
                raw.extend_from_slice(&sealed);
                events.push(serde_json::json!({ "e2e": STANDARD.encode(raw) }));
            }
            Ok(events)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testbox::TestBox;
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha512};

    fn seed(text: &str) -> [u8; 64] {
        Sha512::digest(text.as_bytes()).into()
    }

    fn body() -> Map<String, Value> {
        json!({"model": "rel-1", "messages": [{"role": "user", "content": "Say hi."}],
               "max_tokens": 64, "stream": true})
        .as_object()
        .cloned()
        .unwrap()
    }

    #[test]
    fn matches_python_make_vector() {
        // services/platform/src/trishool_platform/features/sealed/client.py make_vector():
        // the e2e_key from the spec's test seed, and the exact plaintext and headers.
        let test = TestBox::from_seed(seed("trishool box protocol v1 test e2e"));
        let vectors: Value =
            serde_json::from_str(include_str!("../../../vectors/box_protocol_v1.json")).unwrap();
        assert_eq!(test.e2e_key(), vectors["aci"]["e2e_key"].as_str().unwrap());
        let response = ResponseKey::from_seed(seed("trishool box protocol v1 test customer"));
        let sealed = seal_with(
            &test.e2e_key(),
            &body(),
            Some("customer-salt"),
            response,
            [7u8; 32],
            [0u8; NONCE_BYTES],
        )
        .unwrap();
        let opened = test.open_request(&sealed.blob).unwrap();
        assert_eq!(opened, sealed.plaintext);
        let text = String::from_utf8(opened).unwrap();
        assert!(
            text.starts_with(r#"{"cache_salt":"customer-salt","e2e_response_pk":""#),
            "{text}"
        );
        assert!(text.ends_with(r#"","max_tokens":64,"messages":[{"content":"Say hi.","role":"user"}],"model":"rel-1","stream":true}"#));
        assert_eq!(
            sealed.headers,
            json!({"model":"rel-1","max_tokens":64,
            "body_bytes": text.len(), "stream": true, "path": "/v1/chat/completions"})
        );
    }

    #[test]
    fn whole_answer_round_trip() {
        let test = TestBox::from_seed(seed("box"));
        let sealed = seal_request(&test.e2e_key(), &body()).unwrap();
        let plain = test.open_request(&sealed.blob).unwrap();
        let answer = json!({"choices":[{"message":{"content":"hi"}}]});
        let event = TestBox::seal_answer(&plain, &answer).unwrap();
        assert_eq!(sealed.open_answer(&event).unwrap(), answer);
    }

    #[test]
    fn stream_round_trip_and_order() {
        let test = TestBox::from_seed(seed("box"));
        let sealed = seal_request(&test.e2e_key(), &body()).unwrap();
        let plain = test.open_request(&sealed.blob).unwrap();
        let events = TestBox::seal_stream(&plain, &["Hel", "lo"]).unwrap();
        let mut opener = sealed.stream_opener();
        let texts: Vec<_> = events
            .iter()
            .filter_map(|e| opener.feed(e).unwrap())
            .collect();
        assert_eq!(
            texts,
            [Opened::Text("Hel".into()), Opened::Text("lo".into())]
        );
        assert!(opener.done);

        // Out of order: piece 1 before piece 0.
        let mut opener = sealed.stream_opener();
        opener.feed(&events[0]).unwrap();
        let failed = opener.feed(&events[2]).unwrap_err();
        assert_eq!(failed.0, "piece 0 missing or out of order");
    }

    #[test]
    fn delta_pieces_and_text_pieces_open_in_one_stream() {
        let test = TestBox::from_seed(seed("box"));
        let sealed = seal_request(&test.e2e_key(), &body()).unwrap();
        let plain = test.open_request(&sealed.blob).unwrap();
        let thinking = json!({"delta": {"reasoning_content": "Hm."}});
        let finish = json!({"delta": {}, "finish_reason": "stop"});
        let pieces = [
            TestBox::delta_piece(&thinking),
            b"Hi".to_vec(),
            b"{\"delta\":{}}".to_vec(),
            TestBox::delta_piece(&finish),
        ];
        let events = TestBox::seal_stream_raw(&plain, &pieces).unwrap();
        let mut opener = sealed.stream_opener();
        let opened: Vec<_> = events
            .iter()
            .filter_map(|e| opener.feed(e).unwrap())
            .collect();
        assert_eq!(
            opened,
            [
                Opened::Delta(thinking.as_object().unwrap().clone()),
                Opened::Text("Hi".into()),
                // Text that looks like JSON is still text: only 0xff marks a delta piece.
                Opened::Text("{\"delta\":{}}".into()),
                Opened::Delta(finish.as_object().unwrap().clone()),
            ]
        );
        assert!(opener.done);
    }

    #[test]
    fn a_marked_piece_that_is_not_a_delta_object_breaks_the_stream() {
        for bad in [&b"\xffnot json"[..], b"\xff[1]", b"\xff{\"delta\":1}"] {
            assert!(read_piece(bad.to_vec()).is_err(), "{bad:?}");
        }
        assert!(read_piece(b"\xfe".to_vec()).is_err(), "not UTF-8 either");
    }

    #[test]
    fn opens_the_shared_delta_stream_vector() {
        // The box's own bytes (box protocol v1.2, vector e2e_stream_delta).
        let vectors: Value =
            serde_json::from_str(include_str!("../../../vectors/box_protocol_v1.json")).unwrap();
        let v = &vectors["e2e_stream_delta"];
        let shared = hex::decode(v["shared_secret_hex"].as_str().unwrap()).unwrap();
        let pieces = v["pieces"].as_array().unwrap();
        let ct = STANDARD
            .decode(pieces[0]["e2e_init"].as_str().unwrap())
            .unwrap();
        let c = cipher(&shared, &ct, STREAM_INFO);
        let mut opened = vec![];
        for (n, piece) in pieces[1..].iter().enumerate() {
            let raw = b64(piece.get("e2e")).unwrap();
            let (nonce, body) = raw.split_at(NONCE_BYTES);
            assert_eq!(nonce[4..], (n as u64).to_be_bytes());
            let plain = open(&c, nonce, body).unwrap();
            assert_eq!(
                hex::encode(&plain),
                v["plaintexts_hex"][n].as_str().unwrap()
            );
            opened.push(read_piece(plain).unwrap());
        }
        assert_eq!(opened.pop(), Some(Opened::Text(DONE.into())));
        let want: Vec<Opened> = v["opened"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| match o {
                Value::String(t) => Opened::Text(t.clone()),
                Value::Object(m) => Opened::Delta(m.clone()),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(opened, want);
    }

    #[test]
    fn other_keys_cannot_open() {
        let test = TestBox::from_seed(seed("box"));
        let other = TestBox::from_seed(seed("other box"));
        let sealed = seal_request(&test.e2e_key(), &body()).unwrap();
        assert!(other.open_request(&sealed.blob).is_err());
        let plain = test.open_request(&sealed.blob).unwrap();
        let event = TestBox::seal_answer(&plain, &json!({})).unwrap();
        let second = seal_request(&test.e2e_key(), &body()).unwrap();
        assert!(
            second.open_answer(&event).is_err(),
            "a one-time key opens only its own answer"
        );
    }

    #[test]
    fn body_without_max_tokens_is_sealed_as_it_is_with_no_limit_in_the_headers() {
        let test = TestBox::from_seed(seed("box"));
        let mut b = body();
        b.remove("max_tokens");

        let sealed = seal_request(&test.e2e_key(), &b).unwrap();

        assert!(sealed.headers.get("max_tokens").is_none());
        assert!(
            !String::from_utf8(sealed.plaintext)
                .unwrap()
                .contains("max_tokens")
        );
    }

    #[test]
    fn refuses_max_tokens_that_is_not_a_whole_number() {
        let test = TestBox::from_seed(seed("box"));
        let mut b = body();
        b.insert("max_tokens".into(), json!("lots"));
        assert!(seal_request(&test.e2e_key(), &b).is_err());
    }
}
