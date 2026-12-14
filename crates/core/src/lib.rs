//! The Trishool private AI proxy core.
//!
//! An app on this machine talks to the Local API (`http://127.0.0.1:8787/v1`) as if it were
//! OpenAI. For each request the proxy asks the Trishool gateway which box to use, proves that
//! box is a genuine sealed machine running the approved release (its own fresh nonce), seals the
//! request so only that box can open it, and opens the answer here. The box's signed receipt is
//! checked after the answer. Trishool's gateway carries the sealed blob but can't read it.
//!
//! ```text
//!  app ──► Local API (token, Origin/Host guard) ──► route ──► prove box ──► seal ──► gateway ──► box
//!      ◄── OpenAI JSON / SSE ◄── open answer ◄── check receipt ◄──────────────── sealed answer ◄──┘
//! ```
//!
//! Modules: `pyjson` (byte-exact JSON as the platform's Python writes it), `seal` (ML-KEM-768 +
//! HKDF + ChaCha20-Poly1305), `hint` (keyed prefix hint for cache routing, never text),
//! `engine` (route cache, one proof per box, retries), `server` (the Local API), `anthropic`
//! (Messages API on top of chat completions, for Claude Code), `agents` (connect coding agents),
//! `secrets` (keychain or owner-only file), `usage` (ids and counts only), `service` (the one
//! object every front door uses).

pub mod agents;
pub mod anthropic;
pub mod config;
pub mod engine;
pub mod hint;
pub mod pyjson;
pub mod seal;
pub mod secrets;
pub mod server;
pub mod service;
pub mod types;
pub mod usage;
pub mod verifier_pin;

pub use service::Service;
pub use types::*;

/// The app's version, shown in the UI and `trishool-proxy --version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
