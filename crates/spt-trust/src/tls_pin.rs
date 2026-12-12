//! TLS Subject Public Key Info (SPKI) pinning for the SSH3 backend.
//!
//! Spec §9.13: `[profiles.tls].pin_sha256 = []`. Each pin is the SHA-256 of
//! the certificate's DER-encoded `SubjectPublicKeyInfo`, matching the format
//! that `openssl x509 -pubkey -noout | openssl rsa -pubin -outform DER |
//! openssl dgst -sha256` produces.

use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x509_parser::prelude::*;

use spt_core::{Error, Result};

use crate::chain_depth::{check_chain_depth, ChainDepthCap};

/// One or more accepted SPKI SHA-256 hashes (raw 32-byte digests).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TlsPin {
    /// Accepted SPKI SHA-256 digests (32 bytes each).
    pub spki_sha256: Vec<[u8; 32]>,
}

impl TlsPin {
    /// Build a pin set from `SHA256:<base64>` or hex strings.
    pub fn from_strings(strings: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self> {
        let mut out = Vec::new();
        for s in strings {
            out.push(parse_pin_string(s.as_ref())?);
        }
        Ok(Self { spki_sha256: out })
    }

    /// True iff no pins are configured.
    pub fn is_empty(&self) -> bool {
        self.spki_sha256.is_empty()
    }

    /// Number of configured pins.
    pub fn len(&self) -> usize {
        self.spki_sha256.len()
    }

    /// Compute SPKI SHA-256 of a DER-encoded certificate.
    ///
    /// Returns `InvalidConfig` if the certificate fails to parse.
    pub fn spki_sha256_of(cert: &CertificateDer<'_>) -> Result<[u8; 32]> {
        let (_, parsed) = X509Certificate::from_der(cert.as_ref())
            .map_err(|e| Error::InvalidConfig(format!("x509 parse: {e}")))?;
        let spki_der = parsed.tbs_certificate.subject_pki.raw;
        let mut h = Sha256::new();
        h.update(spki_der);
        Ok(h.finalize().into())
    }

    /// Constant-time check whether `digest` matches any configured pin.
    ///
    /// Returns `false` when the pin set is empty.
    pub fn matches_digest(&self, digest: &[u8; 32]) -> bool {
        let mut found = 0u8;
        for want in &self.spki_sha256 {
            // ct_eq returns a Choice; OR the byte-equivalent (0 or 1) into
            // `found`. We never short-circuit so the timing is independent
            // of which pin matched.
            found |= digest.ct_eq(want).unwrap_u8();
        }
        found != 0
    }

    /// Verify `cert` (DER) against the configured pin set.
    ///
    /// Returns `Ok(())` on first match. Returns `TrustFailed` if the
    /// certificate's SPKI does not match any configured pin, or `InvalidConfig`
    /// if the certificate fails to parse.
    pub fn verify(&self, cert: &CertificateDer<'_>) -> Result<()> {
        if self.spki_sha256.is_empty() {
            return Err(Error::InvalidConfig(
                "TlsPin::verify called with empty pin set".into(),
            ));
        }
        let got = Self::spki_sha256_of(cert)?;
        if self.matches_digest(&got) {
            return Ok(());
        }
        // Log the rejection AT THE DETECTION SITE with the expected-vs-received
        // SPKI fingerprints so a TLS MITM is not invisible in-crate. Only
        // public SHA-256 fingerprints are emitted — never key material.
        let (received, expected) = self.mismatch_fingerprints(&got);
        tracing::warn!(
            target: "spt_trust::tls_pin",
            received_spki_sha256 = %received,
            expected_spki_sha256 = %expected,
            "TLS SPKI pin MISMATCH: server certificate public key does not match any \
             configured pin — possible MITM; rejecting"
        );
        Err(Error::TrustFailed(format!(
            "TLS SPKI pin mismatch: got {received}"
        )))
    }

    /// Format the `(received, expected)` SPKI fingerprint pair logged when a
    /// certificate fails the pin check. Split out so the expected≠received diff
    /// is unit-testable without a tracing subscriber. Both are public
    /// `SHA256:<base64>` fingerprints; the expected side joins every configured
    /// pin. Never emits key material.
    #[must_use]
    fn mismatch_fingerprints(&self, got: &[u8; 32]) -> (String, String) {
        let enc = |b: &[u8]| {
            format!(
                "SHA256:{}",
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
            )
        };
        let received = enc(got);
        let expected = self
            .spki_sha256
            .iter()
            .map(|p| enc(p))
            .collect::<Vec<_>>()
            .join(", ");
        (received, expected)
    }

    /// Verify a server-presented certificate chain against both the pin
    /// set and a [`ChainDepthCap`].
    ///
    /// `chain` is in TLS-wire order: index 0 is the end-entity (leaf),
    /// and the remaining entries are intermediates. The pin match is
    /// performed against the leaf (matching `verify`); the depth cap is
    /// enforced via [`check_chain_depth`].
    ///
    /// This is the entry point shared with t5-e1's `PinnedTlsConnector`
    /// `ServerCertVerifier`: it lets both the SSH3 verifier and the
    /// generic pinned-HTTPS connector apply identical policy.
    ///
    /// # Errors
    ///
    /// * [`Error::TrustFailed`] when the chain is empty, when the
    ///   intermediate count meets/exceeds the cap, or when the leaf's
    ///   SPKI does not match any configured pin.
    /// * [`Error::InvalidConfig`] when called with an empty pin set or
    ///   when the leaf fails to parse.
    #[allow(clippy::trivially_copy_pass_by_ref)] // signature matches `check_chain_depth`
    pub fn verify_chain(
        &self,
        chain: &[CertificateDer<'_>],
        depth_cap: &ChainDepthCap,
    ) -> Result<()> {
        check_chain_depth(chain, depth_cap)?;
        // `check_chain_depth` already rejected the empty-chain case, but
        // be defensive in case a future refactor relaxes that.
        let leaf = chain
            .first()
            .ok_or_else(|| Error::TrustFailed("empty TLS certificate chain".to_string()))?;
        self.verify(leaf)
    }
}

fn parse_pin_string(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    let body = s.strip_prefix("SHA256:").unwrap_or(s);
    let bytes = if body.len() == 64 && body.chars().all(|c| c.is_ascii_hexdigit()) {
        // hex form
        hex_decode_32(body)?
    } else {
        // base64 (with or without padding)
        let raw = base64_any(body)?;
        if raw.len() != 32 {
            return Err(Error::InvalidConfig(format!(
                "TLS pin must decode to 32 bytes; got {}",
                raw.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        out
    };
    Ok(bytes)
}

fn hex_decode_32(s: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    for i in 0..32 {
        let byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| Error::InvalidConfig(format!("hex pin: {e}")))?;
        out[i] = byte;
    }
    Ok(out)
}

fn base64_any(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine;
    if s.contains('=') {
        STANDARD
            .decode(s)
            .map_err(|e| Error::InvalidConfig(format!("base64 pin: {e}")))
    } else {
        STANDARD_NO_PAD
            .decode(s)
            .map_err(|e| Error::InvalidConfig(format!("base64 pin: {e}")))
    }
}

// Pull `base64::Engine` into scope for the verify error path above.
use base64::Engine as _;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pin_string_forms() {
        // 32-byte zero digest in three forms.
        let zeros_hex = "0".repeat(64);
        let zeros_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let zeros_b64nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode([0u8; 32]);
        let prefixed = format!("SHA256:{zeros_b64nopad}");
        for s in [
            zeros_hex.as_str(),
            zeros_b64.as_str(),
            zeros_b64nopad.as_str(),
            prefixed.as_str(),
        ] {
            let p = parse_pin_string(s).unwrap();
            assert_eq!(p, [0u8; 32], "input was {s}");
        }
    }

    #[test]
    fn empty_pinset_rejected() {
        let pin = TlsPin::default();
        // Construct a bogus 1-byte cert just to drive the empty-set path.
        let cert = CertificateDer::from(vec![0u8]);
        let r = pin.verify(&cert);
        assert!(r.is_err());
    }

    #[test]
    fn malformed_cert_is_invalid_config() {
        let pin = TlsPin {
            spki_sha256: vec![[0u8; 32]],
        };
        let cert = CertificateDer::from(vec![0x30, 0x00]);
        let err = pin.verify(&cert).unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
    }

    /// Build a self-signed cert and compute its SPKI SHA-256.
    fn gen_cert_and_pin() -> (Vec<u8>, [u8; 32]) {
        use x509_parser::prelude::*;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().to_vec();
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        let mut h = Sha256::new();
        h.update(parsed.tbs_certificate.subject_pki.raw);
        let pin: [u8; 32] = h.finalize().into();
        (der, pin)
    }

    #[test]
    fn verify_accepts_matching_pin_real_cert() {
        let (der, pin) = gen_cert_and_pin();
        let pinset = TlsPin {
            spki_sha256: vec![pin],
        };
        let cert = CertificateDer::from(der);
        pinset.verify(&cert).unwrap();
    }

    #[test]
    fn verify_rejects_when_cert_does_not_match_any_pin() {
        let (der, _real_pin) = gen_cert_and_pin();
        let pinset = TlsPin {
            spki_sha256: vec![[0xAB; 32]],
        };
        let cert = CertificateDer::from(der);
        let err = pinset.verify(&cert).unwrap_err();
        match err {
            Error::TrustFailed(msg) => {
                assert!(msg.contains("TLS SPKI pin mismatch"));
                assert!(msg.contains("SHA256:"));
            }
            other => panic!("expected TrustFailed, got {other:?}"),
        }
    }

    #[test]
    fn pin_mismatch_logs_expected_vs_received_fingerprints() {
        // A pin mismatch is logged AT THE DETECTION SITE with the expected and
        // received SPKI fingerprints (public identifiers, not key material) so a
        // TLS MITM is not invisible in-crate. We assert the code path that feeds
        // the `warn!`: `mismatch_fingerprints` must yield distinct `SHA256:`
        // strings for the real cert vs a bogus pin set. Fails against pre-fix
        // (the helper — and the log — did not exist).
        let (der, real_pin) = gen_cert_and_pin();
        let pinset = TlsPin {
            spki_sha256: vec![[0xAB; 32]],
        };
        let cert = CertificateDer::from(der);
        // The rejection still fires (security preserved: logging does not relax
        // the decision).
        assert!(pinset.verify(&cert).is_err());

        let got = TlsPin::spki_sha256_of(&cert).unwrap();
        // Sanity: the certificate's real SPKI is what we computed.
        assert_eq!(got, real_pin);
        let (received, expected) = pinset.mismatch_fingerprints(&got);
        assert!(received.starts_with("SHA256:"), "received={received}");
        assert!(expected.starts_with("SHA256:"), "expected={expected}");
        assert_ne!(
            received, expected,
            "expected and received fingerprints must differ on a mismatch"
        );
        // The expected side reflects the configured (bogus) pin, not the cert.
        let bogus = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode([0xAB; 32])
        );
        assert_eq!(expected, bogus);
    }

    /// Minimal hand-rolled tracing capture harness that is safe under the
    /// multi-threaded lib-test binary.
    ///
    /// Design: a PROCESS-GLOBAL subscriber is installed exactly once via
    /// [`std::sync::Once`] + `set_global_default` (the `Err` is ignored if a
    /// default is already installed). Installing a single, permanent global
    /// default makes tracing's per-callsite interest cache resolve to
    /// "enabled" once and never flip again. Each emitted event is routed into
    /// a THREAD-LOCAL slot: only the thread that armed its slot records
    /// anything, so parallel sibling tests that hit the same `warn!` callsite
    /// (with an empty slot) record nothing and cannot interfere. This is why
    /// the earlier thread-local `with_default` approach was flaky and this one
    /// is not.
    mod warn_capture {
        use std::cell::RefCell;
        use std::sync::{Arc, Mutex, Once};
        use tracing::field::{Field, Visit};
        use tracing::{span, Event, Level, Metadata, Subscriber};

        /// One captured event: level, target and its `(field, value)` pairs.
        #[derive(Clone)]
        pub struct Captured {
            pub level: Level,
            pub target: String,
            pub fields: Vec<(String, String)>,
        }

        impl Captured {
            /// Value of the first field named `name`, if present.
            pub fn field(&self, name: &str) -> Option<&str> {
                self.fields
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.as_str())
            }
        }

        type Buffer = Arc<Mutex<Vec<Captured>>>;

        thread_local! {
            static SLOT: RefCell<Option<Buffer>> = const { RefCell::new(None) };
        }

        struct FieldVisitor(Vec<(String, String)>);

        impl Visit for FieldVisitor {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0.push((field.name().to_string(), value.to_string()));
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                // `%value` (Display) records via `record_debug` with a
                // `format_args!`, whose Debug rendering is the Display string.
                self.0
                    .push((field.name().to_string(), format!("{value:?}")));
            }
        }

        struct CaptureSubscriber;

        impl Subscriber for CaptureSubscriber {
            fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
            fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
            fn event(&self, event: &Event<'_>) {
                SLOT.with(|slot| {
                    if let Some(buf) = slot.borrow().as_ref() {
                        let meta = event.metadata();
                        let mut v = FieldVisitor(Vec::new());
                        event.record(&mut v);
                        buf.lock().unwrap().push(Captured {
                            level: *meta.level(),
                            target: meta.target().to_string(),
                            fields: v.0,
                        });
                    }
                });
            }
            fn enter(&self, _span: &span::Id) {}
            fn exit(&self, _span: &span::Id) {}
        }

        /// Install the global subscriber exactly once. Idempotent and
        /// parallel-safe.
        fn install() {
            static ONCE: Once = Once::new();
            ONCE.call_once(|| {
                let _ = tracing::subscriber::set_global_default(CaptureSubscriber);
            });
        }

        /// Arm this thread's capture slot, run `f`, disarm, and return the
        /// events emitted on this thread during `f`.
        pub fn capture<R>(f: impl FnOnce() -> R) -> (R, Vec<Captured>) {
            install();
            let buf: Buffer = Arc::new(Mutex::new(Vec::new()));
            SLOT.with(|s| *s.borrow_mut() = Some(buf.clone()));
            let out = f();
            SLOT.with(|s| *s.borrow_mut() = None);
            let events = buf.lock().unwrap().clone();
            (out, events)
        }
    }

    #[test]
    fn pin_mismatch_emits_warn_with_expected_ne_received_fingerprints() {
        // Unlike `pin_mismatch_logs_expected_vs_received_fingerprints` (which
        // only exercises the `mismatch_fingerprints` helper), this test
        // captures the REAL `tracing::warn!` emitted by `verify` at the
        // detection site — so deleting the `warn!` makes this test fail. It
        // proves a TLS-pin MITM is not invisible in-crate: the warning carries
        // distinct received≠expected SPKI fingerprints, and the rejection
        // decision is preserved (logging never relaxes it).
        let (der, _real_pin) = gen_cert_and_pin();
        let pinset = TlsPin {
            spki_sha256: vec![[0xAB; 32]],
        };
        let cert = CertificateDer::from(der);

        let (result, events) = warn_capture::capture(|| pinset.verify(&cert));

        // Decision preserved: still a hard rejection.
        assert!(
            matches!(result, Err(Error::TrustFailed(_))),
            "pin mismatch must still reject, got {result:?}"
        );

        // Exactly the expected WARN event was captured at this callsite.
        let warn = events
            .iter()
            .find(|e| e.level == tracing::Level::WARN && e.target == "spt_trust::tls_pin")
            .expect("expected a WARN event on target spt_trust::tls_pin");

        let received = warn
            .field("received_spki_sha256")
            .expect("warn must carry received_spki_sha256");
        let expected = warn
            .field("expected_spki_sha256")
            .expect("warn must carry expected_spki_sha256");

        assert!(
            !received.is_empty(),
            "received fingerprint must be non-empty"
        );
        assert!(
            !expected.is_empty(),
            "expected fingerprint must be non-empty"
        );
        assert!(
            received.starts_with("SHA256:"),
            "received must look like a SHA256 fingerprint, got {received}"
        );
        assert!(
            expected.starts_with("SHA256:"),
            "expected must look like a SHA256 fingerprint, got {expected}"
        );
        assert_ne!(
            received, expected,
            "the mismatch diff must be real: received must differ from expected"
        );
    }

    #[test]
    fn verify_accepts_pin_in_a_set_of_many() {
        let (der, pin) = gen_cert_and_pin();
        let pinset = TlsPin {
            spki_sha256: vec![[0u8; 32], [0xFF; 32], pin, [0x55; 32]],
        };
        let cert = CertificateDer::from(der);
        pinset.verify(&cert).unwrap();
    }

    #[test]
    fn from_strings_parses_mixed_forms() {
        // Mix hex, base64 (padded), base64 (no pad), and SHA256: prefixed.
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
        use base64::Engine;
        let zeros_hex = "0".repeat(64);
        let zeros_b64 = STANDARD.encode([0u8; 32]);
        let zeros_b64nopad = STANDARD_NO_PAD.encode([0u8; 32]);
        let prefixed = format!("SHA256:{zeros_b64nopad}");
        let pin = TlsPin::from_strings([
            zeros_hex.as_str(),
            zeros_b64.as_str(),
            zeros_b64nopad.as_str(),
            prefixed.as_str(),
        ])
        .unwrap();
        assert_eq!(pin.spki_sha256.len(), 4);
        for p in &pin.spki_sha256 {
            assert_eq!(p, &[0u8; 32]);
        }
    }

    #[test]
    fn from_strings_rejects_wrong_length() {
        // 24 zero bytes → 32 base64 chars without padding → not 32-byte digest.
        let short = base64::engine::general_purpose::STANDARD_NO_PAD.encode([0u8; 24]);
        let err = TlsPin::from_strings([short.as_str()]).unwrap_err();
        match err {
            Error::InvalidConfig(msg) => assert!(msg.contains("32 bytes")),
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
    }

    #[test]
    fn parse_pin_string_rejects_bad_hex() {
        // Exactly 64 chars, but contains a non-hex character → falls through
        // to the base64 path and either decodes wrong-length or fails to decode.
        // We pick a 64-char string of `Z` which is valid base64 but not hex.
        let bad = "Z".repeat(64);
        let err = parse_pin_string(&bad).unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
    }

    #[test]
    fn parse_pin_string_rejects_padded_base64_garbage() {
        // base64 with `=` padding so we hit the STANDARD path; garbage chars.
        let bad = "!!!!====";
        let err = parse_pin_string(bad).unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
    }

    #[test]
    fn parse_pin_string_rejects_nopad_base64_garbage() {
        // No `=` → STANDARD_NO_PAD path; deliberately invalid chars.
        let bad = "%%%%";
        let err = parse_pin_string(bad).unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
    }

    #[test]
    fn parse_pin_string_strips_sha256_prefix() {
        // SHA256: + hex shouldn't trip the parser even when the digest is hex.
        let p = parse_pin_string(&format!("SHA256:{}", "0".repeat(64))).unwrap();
        assert_eq!(p, [0u8; 32]);
    }

    #[test]
    fn hex_decode_32_rejects_nonhex_byte() {
        // 64 chars but a non-hex char in the middle.
        let mut buf = vec![b'0'; 64];
        buf[10] = b'Z';
        let s = String::from_utf8(buf).unwrap();
        let err = hex_decode_32(&s).unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
    }

    #[test]
    fn from_strings_empty_iterator_yields_empty_pin() {
        let pin = TlsPin::from_strings(std::iter::empty::<&str>()).unwrap();
        assert_eq!(pin.spki_sha256, [] as [[u8; 32]; 0]);
        // ... and that empty pin set rejects on verify.
        let cert = CertificateDer::from(vec![0u8]);
        assert!(pin.verify(&cert).is_err());
    }
}
