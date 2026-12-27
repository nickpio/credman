use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Argon2id parameters for encrypted store and backup key derivation.
/// New vaults/backups are written with these; unlock always uses params from the file.
pub const ARGON2_M_KIB: u32 = 64 * 1024;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;

/// Sanity bounds for Argon2 params read from vault/backup headers (DoS / malformed files).
/// 19 MiB is the minimum memory cost accepted from a header. Direct derivation helpers
/// used by tests may still pass smaller parameters; those values are not store headers.
pub const ARGON2_M_KIB_MIN: u32 = 19 * 1024;
pub const ARGON2_M_KIB_MAX: u32 = 1024 * 1024; // 1 GiB
pub const ARGON2_T_COST_MIN: u32 = 1;
pub const ARGON2_T_COST_MAX: u32 = 100;
pub const ARGON2_P_COST_MIN: u32 = 1;
pub const ARGON2_P_COST_MAX: u32 = 16;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),
    #[error("key derivation failed")]
    Kdf,
    #[error("unsupported Argon2 parameters")]
    UnsupportedParams,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong seed phrase or corrupted vault)")]
    Decrypt,
    #[error("invalid nonce length")]
    BadNonce,
}

/// Argon2id parameters used for key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Parameters written by the current build when creating a vault or backup.
    pub const fn current() -> Self {
        Self {
            m_kib: ARGON2_M_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        }
    }

    /// Validate params from an on-disk header before deriving.
    pub fn validated(m_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, CryptoError> {
        if !(ARGON2_M_KIB_MIN..=ARGON2_M_KIB_MAX).contains(&m_kib)
            || !(ARGON2_T_COST_MIN..=ARGON2_T_COST_MAX).contains(&t_cost)
            || !(ARGON2_P_COST_MIN..=ARGON2_P_COST_MAX).contains(&p_cost)
            || m_kib < p_cost.saturating_mul(8)
        {
            return Err(CryptoError::UnsupportedParams);
        }
        // Ensure the argon2 crate accepts them as well.
        let _ = Params::new(m_kib, t_cost, p_cost, Some(KEY_LEN))
            .map_err(|_| CryptoError::UnsupportedParams)?;
        Ok(Self {
            m_kib,
            t_cost,
            p_cost,
        })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey {
    key: [u8; KEY_LEN],
}

impl VaultKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }
}

/// Generate a BIP39 English mnemonic with the requested entropy length for synthetic tests.
#[cfg(test)]
fn generate_mnemonic_with_entropy<const N: usize>() -> Result<String, CryptoError> {
    let mut entropy = Zeroizing::new([0u8; N]);
    OsRng.fill_bytes(entropy.as_mut());
    let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy.as_slice())
        .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Generate a BIP39 24-word English mnemonic (256-bit entropy) for synthetic tests.
#[cfg(test)]
pub fn generate_mnemonic() -> Result<String, CryptoError> {
    generate_mnemonic_with_entropy::<32>()
}

/// Generate a legacy BIP39 12-word English mnemonic (128-bit entropy) for compatibility tests.
#[cfg(test)]
pub fn generate_mnemonic_12() -> Result<String, CryptoError> {
    generate_mnemonic_with_entropy::<16>()
}

fn parse_mnemonic(phrase: &str) -> Result<Mnemonic, CryptoError> {
    let lowered = Zeroizing::new(phrase.to_lowercase());
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &lowered)
        .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
    if !matches!(mnemonic.word_count(), 12 | 24) {
        return Err(CryptoError::InvalidMnemonic(
            "seed phrase must be 12 or 24 BIP39 words".into(),
        ));
    }
    Ok(mnemonic)
}

pub fn validate_mnemonic(phrase: &str) -> Result<(), CryptoError> {
    parse_mnemonic(phrase).map(|_| ())
}

pub fn derive_key(
    mnemonic: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<VaultKey, CryptoError> {
    let parsed = parse_mnemonic(mnemonic)?;
    let normalized = Zeroizing::new(parsed.to_string());
    derive_key_from_secret(normalized.as_bytes(), salt, params)
}

/// Derive a vault key from an arbitrary secret (seed bytes or backup passphrase).
pub fn derive_key_from_secret(
    secret: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<VaultKey, CryptoError> {
    let argon_params = Params::new(params.m_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::UnsupportedParams)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(secret, salt, &mut key)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(VaultKey { key })
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn encrypt(key: &VaultKey, nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_bytes()));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)
}

pub fn decrypt(
    key: &VaultKey,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::BadNonce);
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_bytes()));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonic_roundtrip_validate() {
        let phrase24 = generate_mnemonic().unwrap();
        assert_eq!(phrase24.split_whitespace().count(), 24);
        validate_mnemonic(&phrase24).unwrap();

        let phrase12 = generate_mnemonic_12().unwrap();
        assert_eq!(phrase12.split_whitespace().count(), 12);
        validate_mnemonic(&phrase12).unwrap();

        // Standard BIP39 all-zero test vectors (128-bit and 256-bit entropy).
        let vector12 = format!("{} about", ["abandon"; 11].join(" "));
        let vector24 = format!("{} art", ["abandon"; 23].join(" "));
        validate_mnemonic(&vector12).unwrap();
        validate_mnemonic(&vector24).unwrap();
    }

    #[test]
    fn rejects_unsupported_word_counts_and_invalid_checksums() {
        // Valid BIP39 mnemonics with word counts other than 12 or 24 must be rejected.
        for (entropy_len, expected_words) in [(20usize, 15usize), (24, 18), (28, 21)] {
            let mut entropy = Zeroizing::new(vec![0u8; entropy_len]);
            OsRng.fill_bytes(entropy.as_mut());
            let phrase = Mnemonic::from_entropy_in(Language::English, entropy.as_slice())
                .unwrap()
                .to_string();
            assert_eq!(phrase.split_whitespace().count(), expected_words);
            let err = validate_mnemonic(&phrase).unwrap_err();
            assert!(err.to_string().contains("12 or 24"));
        }

        // Invalid checksums for both 12-word and 24-word phrases must be rejected.
        let bad_12 = ["abandon"; 12].join(" ");
        assert!(validate_mnemonic(&bad_12).is_err());

        let bad_24 = ["abandon"; 24].join(" ");
        assert!(validate_mnemonic(&bad_24).is_err());

        // Non-BIP39 word counts and empty phrases must be rejected.
        for bad in [
            String::new(),
            ["abandon"; 11].join(" "),
            ["abandon"; 13].join(" "),
            ["abandon"; 23].join(" "),
            ["abandon"; 25].join(" "),
        ] {
            assert!(validate_mnemonic(&bad).is_err());
        }
    }

    #[test]
    fn mnemonic_case_and_whitespace_normalize_to_same_key() {
        let salt = random_salt();
        let params = KdfParams {
            m_kib: 16,
            t_cost: 1,
            p_cost: 1,
        };
        for canonical in [generate_mnemonic().unwrap(), generate_mnemonic_12().unwrap()] {
            let messy = format!(
                "  {}  ",
                canonical
                    .split_whitespace()
                    .map(str::to_uppercase)
                    .collect::<Vec<_>>()
                    .join("   \t\n ")
            );
            validate_mnemonic(&messy).unwrap();
            let a = derive_key(&canonical, &salt, &params).unwrap();
            let b = derive_key(&messy, &salt, &params).unwrap();
            assert_eq!(a.as_bytes(), b.as_bytes());
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let salt = random_salt();
        let params = KdfParams::current();
        for phrase in [generate_mnemonic().unwrap(), generate_mnemonic_12().unwrap()] {
            let key = derive_key(&phrase, &salt, &params).unwrap();
            let nonce = random_nonce();
            let pt = b"hello vault";
            let ct = encrypt(&key, &nonce, pt, b"header").unwrap();
            let out = decrypt(&key, &nonce, &ct, b"header").unwrap();
            assert_eq!(out.as_slice(), pt.as_slice());
            assert!(decrypt(&key, &nonce, &ct, b"other-header").is_err());
        }
    }

    #[test]
    fn wrong_seed_fails() {
        let phrase = generate_mnemonic().unwrap();
        let other = generate_mnemonic().unwrap();
        let salt = random_salt();
        let params = KdfParams::current();
        let key = derive_key(&phrase, &salt, &params).unwrap();
        let bad = derive_key(&other, &salt, &params).unwrap();
        let nonce = random_nonce();
        let ct = encrypt(&key, &nonce, b"secret", b"").unwrap();
        assert!(decrypt(&bad, &nonce, &ct, b"").is_err());
    }

    #[test]
    fn derive_uses_explicit_params() {
        let phrase = generate_mnemonic().unwrap();
        let salt = random_salt();
        let a = KdfParams {
            m_kib: 16,
            t_cost: 1,
            p_cost: 1,
        };
        let b = KdfParams {
            m_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let ka = derive_key(&phrase, &salt, &a).unwrap();
        let kb = derive_key(&phrase, &salt, &b).unwrap();
        assert_ne!(ka.as_bytes(), kb.as_bytes());
    }

    #[test]
    fn rejects_out_of_bounds_params() {
        assert!(matches!(
            KdfParams::validated(ARGON2_M_KIB_MIN - 1, 1, 1),
            Err(CryptoError::UnsupportedParams)
        ));
        assert!(matches!(
            KdfParams::validated(ARGON2_M_KIB_MAX + 1, 1, 1),
            Err(CryptoError::UnsupportedParams)
        ));
        assert!(matches!(
            KdfParams::validated(ARGON2_M_KIB, ARGON2_T_COST_MAX + 1, 1),
            Err(CryptoError::UnsupportedParams)
        ));
        assert!(matches!(
            KdfParams::validated(ARGON2_M_KIB, 1, ARGON2_P_COST_MAX + 1),
            Err(CryptoError::UnsupportedParams)
        ));
        assert!(KdfParams::validated(ARGON2_M_KIB_MIN, 1, 1).is_ok());
        assert!(KdfParams::validated(ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_COST).is_ok());
    }

    #[test]
    fn passphrase_secret_derives_distinct_key() {
        let salt = random_salt();
        let params = KdfParams::current();
        let a = derive_key_from_secret(b"passphrase-one", &salt, &params).unwrap();
        let b = derive_key_from_secret(b"passphrase-two", &salt, &params).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}
