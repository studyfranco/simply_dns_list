//! Cryptographic primitives: `CANONICAL_V1` HMAC-SHA256 signing, constant-time token comparison,
//! and XChaCha20-Poly1305 encryption at rest via `DNS_LIST_ENCRYPTION_KEY`.

use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};

/// Mandatory prefix on every `X-Signature-256` header value.
pub const SIGNATURE_PREFIX: &str = "sha256=";

/// Environment variable holding the 32-byte (64 hex character) encryption key.
pub const KEY_ENV_VAR: &str = "DNS_LIST_ENCRYPTION_KEY";

const PLAINTEXT_PREFIX: &str = "v1.plain.";
const SEALED_PREFIX: &str = "v1.xchacha20poly1305.";
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Generates a fresh 32-byte random secret encoded as 64 lowercase hex characters.
#[must_use]
pub fn generate_signing_secret() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// Computes the SHA-256 hex digest of `value`.
#[must_use]
pub fn sha256_hex(value: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value);
    hex::encode(hasher.finalize())
}

/// Compares two strings in constant time by verifying an HMAC digest over `candidate` keyed by a
/// fixed tag against `expected`.
#[must_use]
pub fn constant_time_str_eq(expected: &str, candidate: &str) -> bool {
    if expected.len() != candidate.len() {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(b"simply_dns_list.token_compare.v1") else {
        return false;
    };
    mac.update(expected.as_bytes());
    let expected_tag = mac.finalize().into_bytes();

    let Ok(mut candidate_mac) = Hmac::<Sha256>::new_from_slice(b"simply_dns_list.token_compare.v1")
    else {
        return false;
    };
    candidate_mac.update(candidate.as_bytes());
    candidate_mac.verify_slice(&expected_tag).is_ok()
}

/// Builds the `CANONICAL_V1` signing payload: `METHOD\nTARGET\nTIMESTAMP\nRAW_BODY`.
#[must_use]
pub fn canonical_v1_payload(method: &str, target: &str, timestamp: &str, body: &[u8]) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(method.len() + target.len() + timestamp.len() + body.len() + 3);
    message.extend_from_slice(method.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(target.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(timestamp.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(body);
    message
}

/// Computes `sha256=<hex>` over `payload` using `secret`.
#[must_use]
pub fn compute_signature(secret: &str, payload: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(payload);
    Some(format!(
        "{SIGNATURE_PREFIX}{}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// Reasons a presented `X-Signature-256` header was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureRejection {
    /// Header lacked `sha256=` prefix.
    MissingPrefix,
    /// Hex digest after `sha256=` was invalid.
    MalformedHex,
    /// Constant-time HMAC verification failed.
    Mismatch,
    /// Stored key material could not initialize HMAC.
    KeyUnusable,
}

/// Verifies `provided` (`sha256=<hex>`) against `payload` and `secret` in constant time.
///
/// # Errors
/// Returns [`SignatureRejection`] if the signature format, key, or digest is invalid.
pub fn verify_signature(
    secret: &str,
    payload: &[u8],
    provided: &str,
) -> Result<Vec<u8>, SignatureRejection> {
    let hex_digest = provided
        .trim()
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(SignatureRejection::MissingPrefix)?;
    let provided_bytes =
        hex::decode(hex_digest.trim()).map_err(|_| SignatureRejection::MalformedHex)?;

    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| SignatureRejection::KeyUnusable)?;
    mac.update(payload);
    mac.verify_slice(&provided_bytes)
        .map_err(|_| SignatureRejection::Mismatch)?;

    Ok(provided_bytes)
}

/// Failure modes for sealing and opening stored secrets.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// `DNS_LIST_ENCRYPTION_KEY` was set to something other than 64 hex characters.
    #[error(
        "{KEY_ENV_VAR} must be exactly {} hex characters ({KEY_LEN} bytes); generate one with \
         `openssl rand -hex {KEY_LEN}`",
        KEY_LEN * 2
    )]
    InvalidKey,
    /// Stored envelope is unrecognized or corrupted.
    #[error("Stored secret is malformed or was written by a newer version")]
    MalformedCiphertext,
    /// AEAD authentication failed (wrong key or tampered ciphertext).
    #[error(
        "Stored secret could not be decrypted. This usually means {KEY_ENV_VAR} does not match the \
         key the secret was written with"
    )]
    DecryptionFailed,
    /// AEAD seal failed.
    #[error("Encryption failed")]
    EncryptionFailed,
    /// Reading the encryption key secret file failed.
    #[error(transparent)]
    SecretFile(#[from] crate::config::SecretFileError),
}

/// At-rest cipher protecting signing secrets, feed tokens and upstream credentials.
pub enum SecretCipher {
    /// Local dev fallback when `DNS_LIST_ENCRYPTION_KEY` is unset (`v1.plain.<hex>`).
    Plaintext,
    /// XChaCha20-Poly1305 AEAD envelope (`v1.xchacha20poly1305.<nonce>.<ciphertext>`).
    Sealed(Box<XChaCha20Poly1305>),
}

impl std::fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plaintext => f.write_str("SecretCipher::Plaintext"),
            Self::Sealed(_) => f.write_str("SecretCipher::Sealed(<redacted>)"),
        }
    }
}

impl SecretCipher {
    /// Builds [`SecretCipher`] using `DNS_LIST_ENCRYPTION_KEY` or `ENCRYPTION_KEY`.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if secret-file loading fails or the key is malformed hex.
    pub fn from_env() -> Result<Self, CryptoError> {
        let configured = match crate::config::get_secret_or_env(KEY_ENV_VAR)? {
            Some(value) => Some(value),
            None => crate::config::get_secret_or_env("ENCRYPTION_KEY")?,
        };
        match configured {
            Some(raw) => Self::from_hex_key(raw.trim()),
            None => Ok(Self::Plaintext),
        }
    }

    /// Builds [`SecretCipher::Sealed`] from a 64-character hex string.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKey`] if `hex_key` does not decode to 32 bytes.
    pub fn from_hex_key(hex_key: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(hex_key).map_err(|_| CryptoError::InvalidKey)?;
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let key = Key::try_from(bytes.as_slice()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self::Sealed(Box::new(XChaCha20Poly1305::new(&key))))
    }

    /// Returns `true` when XChaCha20-Poly1305 encryption is active.
    #[must_use]
    pub fn is_encrypting(&self) -> bool {
        matches!(self, Self::Sealed(_))
    }

    pub(crate) fn is_envelope(value: &str) -> bool {
        value.starts_with(PLAINTEXT_PREFIX) || value.starts_with(SEALED_PREFIX)
    }

    pub(crate) fn needs_reseal(&self, value: &str) -> bool {
        self.is_encrypting() && value.starts_with(PLAINTEXT_PREFIX)
    }

    /// Seals `plaintext` for database storage.
    ///
    /// # Errors
    /// Returns [`CryptoError::EncryptionFailed`] if AEAD sealing fails.
    pub fn seal(&self, plaintext: &str) -> Result<String, CryptoError> {
        match self {
            Self::Plaintext => Ok(format!("{PLAINTEXT_PREFIX}{}", hex::encode(plaintext))),
            Self::Sealed(cipher) => {
                let nonce_bytes: [u8; NONCE_LEN] = rand::rng().random();
                let nonce = XNonce::from(nonce_bytes);
                let ciphertext = cipher
                    .encrypt(&nonce, plaintext.as_bytes())
                    .map_err(|_| CryptoError::EncryptionFailed)?;
                Ok(format!(
                    "{SEALED_PREFIX}{}.{}",
                    hex::encode(nonce_bytes),
                    hex::encode(ciphertext)
                ))
            }
        }
    }

    /// Opens a stored envelope written by [`Self::seal`].
    ///
    /// # Errors
    /// Returns [`CryptoError`] if the envelope is malformed or authentication fails.
    pub fn open(&self, stored: &str) -> Result<String, CryptoError> {
        if let Some(encoded) = stored.strip_prefix(PLAINTEXT_PREFIX) {
            let bytes = hex::decode(encoded).map_err(|_| CryptoError::MalformedCiphertext)?;
            return String::from_utf8(bytes).map_err(|_| CryptoError::MalformedCiphertext);
        }

        let body = stored
            .strip_prefix(SEALED_PREFIX)
            .ok_or(CryptoError::MalformedCiphertext)?;
        let (nonce_hex, ciphertext_hex) = body
            .split_once('.')
            .ok_or(CryptoError::MalformedCiphertext)?;

        let nonce_bytes = hex::decode(nonce_hex).map_err(|_| CryptoError::MalformedCiphertext)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(CryptoError::MalformedCiphertext);
        }
        let ciphertext =
            hex::decode(ciphertext_hex).map_err(|_| CryptoError::MalformedCiphertext)?;

        let Self::Sealed(cipher) = self else {
            return Err(CryptoError::DecryptionFailed);
        };

        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| CryptoError::MalformedCiphertext)?;
        let plaintext = cipher
            .decrypt(&nonce, ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?;
        String::from_utf8(plaintext).map_err(|_| CryptoError::MalformedCiphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn canonical_v1_signs_and_verifies() -> TestResult {
        let payload = canonical_v1_payload("POST", "/api/groups", "1700000000", b"{}");
        let sig = compute_signature("s3cr3t", &payload).ok_or("could not sign payload")?;
        assert!(verify_signature("s3cr3t", &payload, &sig).is_ok());
        assert_eq!(
            verify_signature("wrong", &payload, &sig),
            Err(SignatureRejection::Mismatch)
        );
        Ok(())
    }

    #[test]
    fn minted_secrets_and_api_keys_are_unique_32_byte_hex_values() -> TestResult {
        for generate in [
            generate_signing_secret,
            crate::api::support::generate_random_key,
        ] {
            let mut unique = std::collections::HashSet::new();
            for _ in 0..128 {
                let key = generate();
                assert_eq!(key.len(), 64);
                assert_eq!(hex::decode(&key)?.len(), 32);
                assert!(
                    key.bytes()
                        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
                );
                assert!(unique.insert(key));
            }
        }
        Ok(())
    }

    #[test]
    fn signature_verification_rejects_all_single_bit_mutations_and_wrong_lengths() -> TestResult {
        let secret = "test-secret";
        let payload = canonical_v1_payload("GET", "/api/auth/me", "1700000000", b"");
        let signature = compute_signature(secret, &payload).ok_or("could not sign payload")?;
        let tag = verify_signature(secret, &payload, &signature)
            .map_err(|reason| format!("signature rejected: {reason:?}"))?;
        assert_eq!(tag.len(), 32);
        for index in 0..tag.len() {
            for bit in 0..8 {
                let mut mutated = tag.clone();
                mutated[index] ^= 1 << bit;
                let signature = format!("{SIGNATURE_PREFIX}{}", hex::encode(mutated));
                assert_eq!(
                    verify_signature(secret, &payload, &signature),
                    Err(SignatureRejection::Mismatch)
                );
            }
        }
        for len in (0..64).filter(|&len| len != tag.len()) {
            let signature = format!("{SIGNATURE_PREFIX}{}", hex::encode(vec![0xab; len]));
            assert_eq!(
                verify_signature(secret, &payload, &signature),
                Err(SignatureRejection::Mismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn cipher_seals_and_opens_and_rejects_wrong_key() -> TestResult {
        let cipher = SecretCipher::from_hex_key(TEST_KEY)?;
        let sealed = cipher.seal("my-secret")?;
        assert!(sealed.starts_with(SEALED_PREFIX));
        assert_eq!(cipher.open(&sealed)?, "my-secret");

        let wrong = SecretCipher::from_hex_key(&"f".repeat(64))?;
        assert!(matches!(
            wrong.open(&sealed),
            Err(CryptoError::DecryptionFailed)
        ));
        Ok(())
    }

    #[test]
    fn constant_time_str_eq_matches_accurately() {
        assert!(constant_time_str_eq("tok_123456", "tok_123456"));
        assert!(!constant_time_str_eq("tok_123456", "tok_123457"));
        assert!(!constant_time_str_eq("tok_123456", "tok_123"));
    }
}
