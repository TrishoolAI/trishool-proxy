//! Pinned HTTPS to a dstack verifier on another machine.
//!
//! The verifier's answer is trusted as is, so a verifier that isn't on this machine is reached
//! only over HTTPS pinned to its certificate's public key: `TRISHOOL_E2E_VERIFIER_PIN` is the
//! SHA-256 of the certificate's SubjectPublicKeyInfo (SPKI), in hex. The connection passes only
//! if the server's end-entity certificate carries exactly that key; the pin is the trust, so no
//! certificate authority is needed (a self-signed verifier certificate works). Handshake
//! signatures are still checked, so only the holder of the pinned key can answer.
//!
//! Get the pin of a running verifier:
//!
//! ```text
//! openssl s_client -connect verifier.example.com:443 </dev/null 2>/dev/null \
//!   | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
//! ```

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

/// Reads a pin: 64 hex characters (case and `:` separators ignored).
pub fn parse_pin(text: &str) -> anyhow::Result<[u8; 32]> {
    let clean: String = text.trim().chars().filter(|c| *c != ':').collect();
    let bytes = hex::decode(&clean).ok().filter(|b| b.len() == 32).with_context(|| {
        "TRISHOOL_E2E_VERIFIER_PIN must be the SHA-256 of the verifier certificate's public key (SPKI), 64 hex characters"
    })?;
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&bytes);
    Ok(pin)
}

/// The SHA-256 of a certificate's SubjectPublicKeyInfo: what a pin names.
pub fn spki_sha256(cert: &CertificateDer<'_>) -> Option<[u8; 32]> {
    let ee = webpki::EndEntityCert::try_from(cert).ok()?;
    Some(Sha256::digest(ee.subject_public_key_info().as_ref()).into())
}

/// The ring provider: the one reqwest's own TLS uses in this build (no aws-lc C build).
/// rustls 0.23.48 deprecates it for lacking post-quantum key exchange; that is acceptable for
/// this link, whose trust is the pinned key.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// An HTTPS client that talks only to a server holding the pinned key.
pub fn pinned_client(pin: [u8; 32]) -> anyhow::Result<reqwest::Client> {
    let provider = Arc::new(ring_provider());
    let algorithms = provider.signature_verification_algorithms;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS set-up for the verifier failed")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SpkiPin { pin, algorithms }))
        .with_no_client_auth();
    reqwest::Client::builder()
        .user_agent(concat!("trishool-proxy/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .https_only(true)
        .use_preconfigured_tls(tls)
        .build()
        .context("the pinned verifier client couldn't be built")
}

#[derive(Debug)]
struct SpkiPin {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for SpkiPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match spki_sha256(end_entity) {
            Some(seen) if seen == self.pin => Ok(ServerCertVerified::assertion()),
            Some(_) => {
                tracing::warn!("verifier certificate key doesn't match TRISHOOL_E2E_VERIFIER_PIN");
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ))
            }
            None => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A one-request HTTPS server on 127.0.0.1 with a fresh self-signed key; returns its URL and
    /// the pin of its key.
    async fn tls_server() -> (String, [u8; 32]) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = cert.der().clone();
        let pin = spki_sha256(&der).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (format!("https://localhost:{port}/"), pin)
    }

    #[tokio::test]
    async fn a_verifier_holding_the_pinned_key_is_reached() {
        let (url, pin) = tls_server().await;

        let reply = pinned_client(pin).unwrap().get(&url).send().await.unwrap();

        assert_eq!(reply.status(), 200);
        assert_eq!(reply.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn a_verifier_with_any_other_key_is_refused() {
        let (url, mut pin) = tls_server().await;
        pin[0] ^= 1;

        let err = pinned_client(pin).unwrap().get(&url).send().await;

        assert!(err.is_err(), "{err:?}");
    }

    #[tokio::test]
    async fn the_pinned_client_never_falls_back_to_plain_http() {
        let (_, pin) = tls_server().await;

        let err = pinned_client(pin)
            .unwrap()
            .get("http://127.0.0.1:1/")
            .send()
            .await;

        assert!(err.is_err());
    }

    #[test]
    fn pins_are_64_hex_characters() {
        let hex = "Ab".repeat(32);
        assert_eq!(parse_pin(&hex).unwrap(), [0xab; 32]);
        let colons = vec!["ab"; 32].join(":");
        assert_eq!(parse_pin(&colons).unwrap(), [0xab; 32]);
        for bad in [
            "",
            "ab",
            &"ab".repeat(31),
            &"zz".repeat(32),
            &"ab".repeat(33),
        ] {
            let e = parse_pin(bad).expect_err(bad).to_string();
            assert!(e.contains("TRISHOOL_E2E_VERIFIER_PIN"), "{e}");
        }
    }
}
