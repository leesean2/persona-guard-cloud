//! Crypto backend for `jsonwebtoken`: sign HS256, verify HS256 / RS256 / ES256.
//!
//! Since version 10, jsonwebtoken needs a crypto backend: either one of its `rust_crypto` /
//! `aws_lc_rs` features, or a [`CryptoProvider`] installed by the application. The built-in
//! backends would add code we do not want: `rust_crypto` builds the `rsa` crate (affected by
//! RUSTSEC-2023-0071 with no fixed release, so `cargo audit` would fail), and `aws_lc_rs` builds
//! a C library.
//!
//! * **HS256** (shared-secret tokens, see `auth`): HMAC-SHA256 with the RustCrypto `hmac`/`sha2`
//!   crates (already in the build through sqlx), constant-time comparison (`Mac::verify_slice`).
//!   This is also the only algorithm that can be *signed*, which tests use.
//! * **RS256 / ES256, verification only** (company SSO over OIDC, see `oidc`): the signature check
//!   is `ring`, which rustls already builds, so no extra crate and no `rsa`. RSA keys must have
//!   2048..8192-bit moduli; ES256 keys must be P-256 points. A key is used only for its own
//!   algorithm family, so an RSA *public* key can never be used as an HMAC secret (the classic
//!   algorithm-confusion attack).
//!
//! Every other algorithm is refused here, as well as by `Validation`, and JWK helpers are not
//! supported.
//!
//! **Order matters:** jsonwebtoken fixes its process-wide provider the first time a token is
//! encoded or decoded. [`install`] must run before that; `auth::verify` and `main` call it, and
//! code that encodes tokens (tests) must call it first too.

use std::sync::Once;

// hmac 0.13: key construction (`new_from_slice`) lives on `KeyInit`.
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::crypto::{CryptoProvider, JwtSigner, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::{ErrorKind, Result};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, DecodingKeyKind, EncodingKey};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256};
use sha2::Sha256;
// The Signer/Verifier traits jsonwebtoken's CryptoProvider is built on, taken from jsonwebtoken's
// own re-export rather than a direct `signature` dependency: the traits must be the very version
// jsonwebtoken uses, and a direct dependency let them drift apart (a Dependabot bump of
// `signature` alone to 3.0 broke the build with "multiple different versions of crate
// `signature`"). Now the version follows jsonwebtoken and cannot be bumped on its own.
use jsonwebtoken::signature::{self, Signer, Verifier};

type HmacSha256 = Hmac<Sha256>;

struct Hs256Signer(HmacSha256);

impl Signer<Vec<u8>> for Hs256Signer {
    fn try_sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, signature::Error> {
        let mut mac = self.0.clone();
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

impl JwtSigner for Hs256Signer {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

struct Hs256Verifier(HmacSha256);

impl Verifier<Vec<u8>> for Hs256Verifier {
    fn verify(&self, msg: &[u8], sig: &Vec<u8>) -> std::result::Result<(), signature::Error> {
        let mut mac = self.0.clone();
        mac.update(msg);
        // Constant-time comparison.
        mac.verify_slice(sig).map_err(|_| signature::Error::new())
    }
}

impl JwtVerifier for Hs256Verifier {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

fn signer(alg: &Algorithm, key: &EncodingKey) -> Result<Box<dyn JwtSigner>> {
    if *alg != Algorithm::HS256 {
        return Err(ErrorKind::InvalidAlgorithm.into());
    }
    if key.family() != AlgorithmFamily::Hmac {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    let mac =
        HmacSha256::new_from_slice(key.as_bytes()).map_err(|_| ErrorKind::InvalidKeyFormat)?;
    Ok(Box::new(Hs256Signer(mac)))
}

// ---- RS256 / ES256 verification with ring ------------------------------------------------------

/// An RSA modulus accepted by `ring::signature::RSA_PKCS1_2048_8192_SHA256` (2048..=8192 bits).
pub(crate) const MIN_RSA_MODULUS_BYTES: usize = 256;
pub(crate) const MAX_RSA_MODULUS_BYTES: usize = 1024;
/// Practical upper bound on RSA public exponents (covers 65537 and even large primes cleanly).
pub(crate) const MAX_RSA_EXPONENT_BYTES: usize = 8;

fn sig_bytes(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[start..]
}

/// Checks big-endian RSA `(n, e)` components before turning them into DER or admitting a JWK:
/// modulus must be 2048..=8192 bits and exponent must be odd, `>= 3`, and bounded in size.
pub(crate) fn valid_rsa_components(n: &[u8], e: &[u8]) -> bool {
    let n = sig_bytes(n);
    let e = sig_bytes(e);
    let n_ok = (MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&n.len());
    let e_ok = !e.is_empty()
        && e.len() <= MAX_RSA_EXPONENT_BYTES
        && (e[e.len() - 1] & 1) == 1
        && (e.len() > 1 || e[0] >= 3);
    n_ok && e_ok
}

/// DER length octets (definite form, supporting arbitrary `usize` lengths without truncation).
fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        let octets = &bytes[first..];
        out.push(0x80 | octets.len() as u8);
        out.extend_from_slice(octets);
    }
}

/// A positive ASN.1 INTEGER from big-endian magnitude bytes (leading zeros stripped, one `0x00`
/// added when the top bit is set, as DER requires).
fn der_uint(magnitude: &[u8], out: &mut Vec<u8>) {
    let start = magnitude
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(magnitude.len());
    let m = &magnitude[start..];
    let pad = m.first().is_none_or(|b| b & 0x80 != 0);
    out.push(0x02);
    der_len(m.len() + usize::from(pad), out);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(m);
}

/// PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`, the format
/// ring's RSA verification takes.
fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(n.len() + e.len() + 12);
    der_uint(n, &mut body);
    der_uint(e, &mut body);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    der_len(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

struct RingVerifier {
    alg: Algorithm,
    scheme: &'static dyn ring::signature::VerificationAlgorithm,
    public_key: Vec<u8>,
}

impl Verifier<Vec<u8>> for RingVerifier {
    fn verify(&self, msg: &[u8], sig: &Vec<u8>) -> std::result::Result<(), signature::Error> {
        UnparsedPublicKey::new(self.scheme, &self.public_key)
            .verify(msg, sig)
            .map_err(|_| signature::Error::new())
    }
}

impl JwtVerifier for RingVerifier {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
}

fn rsa_verifier(key: &DecodingKey) -> Result<Box<dyn JwtVerifier>> {
    if key.family() != AlgorithmFamily::Rsa {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    let public_key = match key.kind() {
        DecodingKeyKind::RsaModulusExponent { n, e } => {
            if !valid_rsa_components(n, e) {
                return Err(
                    ErrorKind::InvalidRsaKey("invalid RSA modulus or exponent".into()).into(),
                );
            }
            rsa_public_key_der(n, e)
        }
        DecodingKeyKind::SecretOrDer(der) => der.clone(),
    };
    Ok(Box::new(RingVerifier {
        alg: Algorithm::RS256,
        scheme: &RSA_PKCS1_2048_8192_SHA256,
        public_key,
    }))
}

fn ec_verifier(key: &DecodingKey) -> Result<Box<dyn JwtVerifier>> {
    if key.family() != AlgorithmFamily::Ec {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    // An uncompressed P-256 point: 0x04 || x (32 bytes) || y (32 bytes). ring checks that it lies
    // on the curve; any other length (P-384, P-521, compressed) is refused here.
    let point = key.try_get_as_bytes()?;
    if point.len() != 65 || point[0] != 0x04 {
        return Err(ErrorKind::InvalidEcdsaKey.into());
    }
    Ok(Box::new(RingVerifier {
        alg: Algorithm::ES256,
        scheme: &ECDSA_P256_SHA256_FIXED,
        public_key: point.to_vec(),
    }))
}

fn verifier(alg: &Algorithm, key: &DecodingKey) -> Result<Box<dyn JwtVerifier>> {
    match alg {
        Algorithm::HS256 => {
            if key.family() != AlgorithmFamily::Hmac {
                return Err(ErrorKind::InvalidKeyFormat.into());
            }
            let mac = HmacSha256::new_from_slice(key.try_get_as_bytes()?)
                .map_err(|_| ErrorKind::InvalidKeyFormat)?;
            Ok(Box::new(Hs256Verifier(mac)))
        }
        Algorithm::RS256 => rsa_verifier(key),
        Algorithm::ES256 => ec_verifier(key),
        _ => Err(ErrorKind::InvalidAlgorithm.into()),
    }
}

static PROVIDER: CryptoProvider = CryptoProvider {
    signer_factory: signer,
    verifier_factory: verifier,
    // JWKs are not used: tokens are verified with the shared secret only.
    key_utils: KeyUtils::new_unimplemented(),
};

/// Installs this provider as jsonwebtoken's process-wide backend. Idempotent.
///
/// Panics if jsonwebtoken already fixed a different provider, which happens only when a token
/// was encoded or decoded before this call: failing loudly beats every token check panicking.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if let Err(existing) = PROVIDER.install_default() {
            assert!(
                std::ptr::eq(existing, &PROVIDER),
                "jsonwebtoken fixed another CryptoProvider before persona-guard's HS256 provider \
                 was installed; call jwt_crypto::install() before encoding or decoding any token"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{decode, encode, Header, Validation};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct C {
        sub: String,
        exp: usize,
    }

    fn claims() -> C {
        C {
            sub: "x".into(),
            exp: (chrono::Utc::now().timestamp() + 600) as usize,
        }
    }

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn hs256_round_trips_and_matches_the_standard_signature() {
        install();
        install(); // idempotent

        // One value: `claims()` reads the clock, and two calls can land in different seconds.
        let sent = claims();
        let token = encode(
            &Header::new(Algorithm::HS256),
            &sent,
            &EncodingKey::from_secret(SECRET).unwrap(),
        )
        .unwrap();
        let back = decode::<C>(
            &token,
            &DecodingKey::from_secret(SECRET).unwrap(),
            &Validation::new(Algorithm::HS256),
        )
        .unwrap();
        assert_eq!(back.claims, sent);

        // Known-answer check against an independent HMAC-SHA256 of the same signing input, so the
        // provider cannot be "consistent with itself" but wrong.
        let (signing_input, sig) = token.rsplit_once('.').unwrap();
        let mut mac = HmacSha256::new_from_slice(SECRET).unwrap();
        mac.update(signing_input.as_bytes());
        let expected = mac.finalize().into_bytes();
        use base64_check::decode_url_no_pad;
        assert_eq!(decode_url_no_pad(sig), expected.to_vec());
    }

    #[test]
    fn tampered_wrong_key_and_other_algorithms_are_rejected() {
        install();
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(SECRET).unwrap(),
        )
        .unwrap();
        let v = Validation::new(Algorithm::HS256);

        // another secret
        assert!(decode::<C>(
            &token,
            &DecodingKey::from_secret(b"another secret, 32 bytes long!!!").unwrap(),
            &v
        )
        .is_err());
        // one flipped signature character (the first one: the last base64 character partly
        // encodes padding bits, which a decoder may ignore)
        let (head, sig) = token.rsplit_once('.').unwrap();
        let first = sig.chars().next().unwrap();
        let bad = format!(
            "{head}.{}{}",
            if first == 'A' { 'B' } else { 'A' },
            &sig[1..]
        );
        assert!(decode::<C>(&bad, &DecodingKey::from_secret(SECRET).unwrap(), &v).is_err());
        // payload swapped under the old signature
        let parts: Vec<&str> = token.split('.').collect();
        let other = encode(
            &Header::new(Algorithm::HS256),
            &C {
                sub: "admin".into(),
                exp: claims().exp,
            },
            &EncodingKey::from_secret(b"k").unwrap(),
        )
        .unwrap();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            other.split('.').nth(1).unwrap(),
            parts[2]
        );
        assert!(decode::<C>(&forged, &DecodingKey::from_secret(SECRET).unwrap(), &v).is_err());

        // the provider itself refuses anything but HS256, independent of Validation
        assert!(signer(
            &Algorithm::HS384,
            &EncodingKey::from_secret(SECRET).unwrap()
        )
        .is_err());
        assert!(verifier(
            &Algorithm::RS256,
            &DecodingKey::from_secret(SECRET).unwrap()
        )
        .is_err());
        assert!(encode(
            &Header::new(Algorithm::HS512),
            &claims(),
            &EncodingKey::from_secret(SECRET).unwrap()
        )
        .is_err());
    }

    #[test]
    fn a_key_is_only_ever_used_for_its_own_algorithm_family() {
        // The classic confusion attack: sign HS256 with the *public* key bytes of an RSA/EC key.
        // The verifier must not take a public key as an HMAC secret, nor an HMAC secret as a
        // public key, nor an EC key for RSA.
        let rsa = DecodingKey::from_rsa_raw_components(&[0xC1; 256], &[1, 0, 1]);
        let mut point = vec![0x04];
        point.extend([7u8; 64]);
        let ec = DecodingKey::from_ec_der(&point);
        let secret = DecodingKey::from_secret(SECRET).unwrap();

        assert!(
            verifier(&Algorithm::HS256, &rsa).is_err(),
            "RSA key as HMAC secret"
        );
        assert!(
            verifier(&Algorithm::HS256, &ec).is_err(),
            "EC key as HMAC secret"
        );
        assert!(
            verifier(&Algorithm::RS256, &secret).is_err(),
            "secret as RSA key"
        );
        assert!(
            verifier(&Algorithm::RS256, &ec).is_err(),
            "EC key as RSA key"
        );
        assert!(
            verifier(&Algorithm::ES256, &secret).is_err(),
            "secret as EC key"
        );
        assert!(
            verifier(&Algorithm::ES256, &rsa).is_err(),
            "RSA key as EC key"
        );
        // matching families are accepted (the signature itself is checked on use)
        assert!(verifier(&Algorithm::RS256, &rsa).is_ok());
        assert!(verifier(&Algorithm::ES256, &ec).is_ok());
        // an EC point of the wrong size (P-384 is 97 bytes) or format is refused
        assert!(verifier(&Algorithm::ES256, &DecodingKey::from_ec_der(&[4u8; 97])).is_err());
        assert!(verifier(&Algorithm::ES256, &DecodingKey::from_ec_der(&[2u8; 33])).is_err());
        // algorithms beyond the three are refused even with a fitting key
        for alg in [
            Algorithm::RS384,
            Algorithm::PS256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ] {
            assert!(
                verifier(&alg, &rsa).is_err() && verifier(&alg, &ec).is_err(),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn rsa_public_key_der_matches_the_asn1_rules() {
        // modulus with the top bit set needs a 0x00 pad; a leading zero in the input is dropped
        assert_eq!(
            rsa_public_key_der(&[0x00, 0x80, 0x01], &[1, 0, 1]),
            [0x30, 0x0A, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01]
        );
        // no pad when the top bit is clear
        assert_eq!(
            rsa_public_key_der(&[0x7F, 0x01], &[3]),
            [0x30, 0x07, 0x02, 0x02, 0x7F, 0x01, 0x02, 0x01, 0x03]
        );
        // a 2048-bit modulus (256 bytes, top bit set) -> long-form lengths
        let der = rsa_public_key_der(&[0xFF; 256], &[1, 0, 1]);
        assert_eq!(&der[..4], [0x30, 0x82, 0x01, 0x0A]);
        assert_eq!(&der[4..8], [0x02, 0x82, 0x01, 0x01]);
        assert_eq!(der.len(), 4 + 4 + 1 + 256 + 5);

        // lengths >= 65536 encode cleanly with 3+ length octets instead of truncating to 16 bits
        let mut big = Vec::new();
        der_len(0x01_0203, &mut big);
        assert_eq!(big, [0x83, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn rsa_verifier_rejects_weak_oversized_and_invalid_exponents() {
        // Too small (< 2048 bits) or too large (> 8192 bits)
        assert!(rsa_verifier(&DecodingKey::from_rsa_raw_components(
            &[0xC1; 255],
            &[1, 0, 1]
        ))
        .is_err());
        assert!(rsa_verifier(&DecodingKey::from_rsa_raw_components(
            &[0xC1; 1025],
            &[1, 0, 1]
        ))
        .is_err());
        // Weak or invalid exponents: 0, 1, 2 (even), oversized
        for bad_e in [&[][..], &[0], &[1], &[2], &[1, 0, 0], &[3; 9]] {
            assert!(
                rsa_verifier(&DecodingKey::from_rsa_raw_components(&[0xC1; 256], bad_e)).is_err(),
                "exponent {bad_e:?} must be rejected"
            );
        }
        // Valid 8192-bit upper boundary with e=3 or e=65537
        assert!(rsa_verifier(&DecodingKey::from_rsa_raw_components(&[0xC1; 1024], &[3])).is_ok());
    }

    /// Minimal base64url (no padding) decoder for the known-answer test, so the check does not
    /// rely on jsonwebtoken's own encoding.
    mod base64_check {
        pub fn decode_url_no_pad(s: &str) -> Vec<u8> {
            let val = |c: u8| -> u32 {
                match c {
                    b'A'..=b'Z' => (c - b'A') as u32,
                    b'a'..=b'z' => (c - b'a' + 26) as u32,
                    b'0'..=b'9' => (c - b'0' + 52) as u32,
                    b'-' => 62,
                    b'_' => 63,
                    _ => panic!("not base64url"),
                }
            };
            let bytes = s.as_bytes();
            let mut out = Vec::new();
            for chunk in bytes.chunks(4) {
                let mut acc = 0u32;
                for (i, &c) in chunk.iter().enumerate() {
                    acc |= val(c) << (18 - 6 * i);
                }
                let n = chunk.len() * 6 / 8;
                for i in 0..n {
                    out.push((acc >> (16 - 8 * i)) as u8);
                }
            }
            out
        }
    }
}
