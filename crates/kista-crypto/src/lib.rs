#![forbid(unsafe_code)]
//! Zero-I/O cryptographic primitives for `kista`.
//!
//! Envelope layout (32-byte fixed header + ciphertext + 16-byte Poly1305 tag):
//! `[ magic: "KSTA" (4B) | format_version: u8 | flags: u8 | blob_kind: u8 | reserved: u8 = 0 | nonce: 24B ]`
//!
//! Fixed 68-byte AAD:
//! `repo_id[32] || format_version[1] || flags[1] || blob_kind[1] || reserved[1] || object_id[32]`

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAGIC: [u8; 4] = *b"KSTA";
pub const FORMAT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const AAD_LEN: usize = 68;
pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 32;

pub const FLAG_ZSTD: u8 = 0b0000_0001;
pub const FLAG_METADATA: u8 = 0b0000_0010;

/// Conservative safety caps when parsing Argon2id parameters from a key slot.
pub const MAX_ARGON2_MEMORY_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
pub const MAX_ARGON2_ITERATIONS: u32 = 100;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 256 * 1024; // 256 MiB
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("envelope too short (expected at least {expected} bytes, got {actual})")]
    Truncated { expected: usize, actual: usize },
    #[error("invalid envelope magic")]
    BadMagic,
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),
    #[error("non-zero reserved header byte: {0:#04x}")]
    NonZeroReserved(u8),
    #[error("unknown blob kind: {0}")]
    UnknownBlobKind(u8),
    #[error("AEAD authentication failed (corrupted data, wrong key, or AAD mismatch)")]
    AuthFailed,
    #[error("OS CSPRNG failure: {0}")]
    RngFailed(String),
    #[error("invalid Argon2id parameters: {0}")]
    InvalidKdfParams(String),
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("invalid master key length: expected 32 bytes, got {0}")]
    InvalidKeyLength(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobKind {
    Config = 1,
    KeySlot = 2,
    Index = 3,
    Snapshot = 4,
    Tree = 5,
    Chunk = 6,
    Trailer = 7,
    Lock = 8,
}

impl BlobKind {
    pub fn from_u8(v: u8) -> Result<Self, CryptoError> {
        match v {
            1 => Ok(Self::Config),
            2 => Ok(Self::KeySlot),
            3 => Ok(Self::Index),
            4 => Ok(Self::Snapshot),
            5 => Ok(Self::Tree),
            6 => Ok(Self::Chunk),
            7 => Ok(Self::Trailer),
            8 => Ok(Self::Lock),
            other => Err(CryptoError::UnknownBlobKind(other)),
        }
    }

    pub fn context_str(self) -> &'static str {
        match self {
            Self::Config => "kista v1 config",
            Self::KeySlot => "kista v1 keyslot",
            Self::Index => "kista v1 index",
            Self::Snapshot => "kista v1 snapshot",
            Self::Tree => "kista v1 tree",
            Self::Chunk => "kista v1 chunk",
            Self::Trailer => "kista v1 trailer",
            Self::Lock => "kista v1 lock",
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn random() -> Result<Self, CryptoError> {
        let mut buf = [0u8; KEY_LEN];
        fill_random(&mut buf)?;
        Ok(Self(buf))
    }

    /// Derive a domain-separated subkey using `BLAKE3 derive_key`.
    pub fn derive_subkey(&self, kind: BlobKind) -> Self {
        let derived = blake3::derive_key(kind.context_str(), &self.0);
        Self(derived)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.memory_kib == 0 || self.memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(format!(
                "memory_kib {} out of bounds (1..={})",
                self.memory_kib, MAX_ARGON2_MEMORY_KIB
            )));
        }
        if self.iterations == 0 || self.iterations > MAX_ARGON2_ITERATIONS {
            return Err(CryptoError::InvalidKdfParams(format!(
                "iterations {} out of bounds (1..={})",
                self.iterations, MAX_ARGON2_ITERATIONS
            )));
        }
        if self.parallelism == 0 || self.parallelism > MAX_ARGON2_PARALLELISM {
            return Err(CryptoError::InvalidKdfParams(format!(
                "parallelism {} out of bounds (1..={})",
                self.parallelism, MAX_ARGON2_PARALLELISM
            )));
        }
        Ok(())
    }
}

/// Fill a buffer using the OS CSPRNG (`getrandom`). Fails hard on error.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(dest).map_err(|e| CryptoError::RngFailed(e.to_string()))
}

/// Derive a 32-byte Key-Encryption-Key (KEK) from a passphrase using Argon2id.
/// The internal Argon2 working memory is dropped before returning.
pub fn derive_kek(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(SecretKey(out))
}

/// Build the unambiguous fixed-length 68-byte AAD vector.
pub fn build_aad(
    repo_id: &[u8; 32],
    format_version: u8,
    flags: u8,
    blob_kind: BlobKind,
    reserved: u8,
    object_id: &[u8; 32],
) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[0..32].copy_from_slice(repo_id);
    aad[32] = format_version;
    aad[33] = flags;
    aad[34] = blob_kind as u8;
    aad[35] = reserved;
    aad[36..68].copy_from_slice(object_id);
    aad
}

/// Encrypt a plaintext payload into the versioned `KSTA` binary envelope.
pub fn seal(
    key: &SecretKey,
    repo_id: &[u8; 32],
    blob_kind: BlobKind,
    flags: u8,
    object_id: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut nonce_bytes)?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = build_aad(repo_id, FORMAT_VERSION, flags, blob_kind, 0, object_id);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&MAGIC);
    out.push(FORMAT_VERSION);
    out.push(flags);
    out.push(blob_kind as u8);
    out.push(0); // reserved
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[derive(Debug)]
pub struct OpenedEnvelope {
    pub flags: u8,
    pub blob_kind: BlobKind,
    pub plaintext: Vec<u8>,
}

/// Parse, validate, verify AEAD tag, and decrypt a `KSTA` binary envelope.
pub fn open(
    key: &SecretKey,
    repo_id: &[u8; 32],
    expected_kind: BlobKind,
    object_id: &[u8; 32],
    envelope: &[u8],
) -> Result<OpenedEnvelope, CryptoError> {
    let min_len = HEADER_LEN + TAG_LEN;
    if envelope.len() < min_len {
        return Err(CryptoError::Truncated {
            expected: min_len,
            actual: envelope.len(),
        });
    }
    if envelope[0..4] != MAGIC {
        return Err(CryptoError::BadMagic);
    }
    let version = envelope[4];
    if version != FORMAT_VERSION {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    let flags = envelope[5];
    let blob_kind = BlobKind::from_u8(envelope[6])?;
    if blob_kind != expected_kind {
        return Err(CryptoError::AuthFailed);
    }
    let reserved = envelope[7];
    if reserved != 0 {
        return Err(CryptoError::NonZeroReserved(reserved));
    }

    let nonce = XNonce::from_slice(&envelope[8..HEADER_LEN]);
    let ciphertext = &envelope[HEADER_LEN..];
    let aad = build_aad(repo_id, version, flags, blob_kind, reserved, object_id);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthFailed)?;

    Ok(OpenedEnvelope {
        flags,
        blob_kind,
        plaintext,
    })
}

/// Wrap the repository master key using a KEK, bound to `repo_id` and `slot_id`.
pub fn wrap_master_key(
    kek: &SecretKey,
    repo_id: &[u8; 32],
    slot_id: &[u8; 16],
    master_key: &SecretKey,
) -> Result<Vec<u8>, CryptoError> {
    let mut object_id = [0u8; 32];
    object_id[0..16].copy_from_slice(slot_id);
    seal(
        kek,
        repo_id,
        BlobKind::KeySlot,
        FLAG_METADATA,
        &object_id,
        master_key.as_bytes(),
    )
}

/// Unwrap the repository master key from an encrypted key slot envelope.
pub fn unwrap_master_key(
    kek: &SecretKey,
    repo_id: &[u8; 32],
    slot_id: &[u8; 16],
    wrapped: &[u8],
) -> Result<SecretKey, CryptoError> {
    let mut object_id = [0u8; 32];
    object_id[0..16].copy_from_slice(slot_id);
    let mut opened = open(kek, repo_id, BlobKind::KeySlot, &object_id, wrapped)?;
    if opened.plaintext.len() != KEY_LEN {
        opened.plaintext.zeroize();
        return Err(CryptoError::InvalidKeyLength(opened.plaintext.len()));
    }
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&opened.plaintext);
    opened.plaintext.zeroize();
    Ok(SecretKey(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_tamper_rejected() {
        let repo_id = [0x11u8; 32];
        let obj_id = [0x22u8; 32];
        let master = SecretKey::random().expect("rng");
        let subkey = master.derive_subkey(BlobKind::Chunk);
        let msg = b"hello kista encrypted world";

        let env = seal(&subkey, &repo_id, BlobKind::Chunk, FLAG_ZSTD, &obj_id, msg).expect("seal");
        assert_eq!(&env[0..4], &MAGIC);
        assert_eq!(env[4], FORMAT_VERSION);
        assert_eq!(env[7], 0);

        let opened = open(&subkey, &repo_id, BlobKind::Chunk, &obj_id, &env).expect("open");
        assert_eq!(opened.plaintext, msg);
        assert_eq!(opened.flags, FLAG_ZSTD);

        // Wrong object_id rejected
        let wrong_obj = [0x33u8; 32];
        assert!(open(&subkey, &repo_id, BlobKind::Chunk, &wrong_obj, &env).is_err());

        // Wrong repo_id rejected
        let wrong_repo = [0x44u8; 32];
        assert!(open(&subkey, &wrong_repo, BlobKind::Chunk, &obj_id, &env).is_err());

        // Wrong blob_kind rejected
        assert!(open(&subkey, &repo_id, BlobKind::Snapshot, &obj_id, &env).is_err());

        // 1-bit flip in every region rejected
        for i in 0..env.len() {
            let mut tampered = env.clone();
            tampered[i] ^= 0x01;
            assert!(
                open(&subkey, &repo_id, BlobKind::Chunk, &obj_id, &tampered).is_err(),
                "tamper at byte {i} was not rejected"
            );
        }
    }

    #[test]
    fn key_wrap_unwrap_with_argon2id() {
        let repo_id = [0xAAu8; 32];
        let slot_id = [0xBBu8; 16];
        let salt = [0xCCu8; SALT_LEN];
        let params = KdfParams {
            memory_kib: 8 * 1024, // fast test value
            iterations: 1,
            parallelism: 1,
        };
        let kek = derive_kek(b"correct horse battery staple", &salt, params).expect("kek");
        let master = SecretKey::random().expect("master");
        let wrapped = wrap_master_key(&kek, &repo_id, &slot_id, &master).expect("wrap");
        let unwrapped = unwrap_master_key(&kek, &repo_id, &slot_id, &wrapped).expect("unwrap");
        assert_eq!(master.as_bytes(), unwrapped.as_bytes());

        let wrong_kek = derive_kek(b"wrong passphrase", &salt, params).expect("wrong kek");
        assert!(unwrap_master_key(&wrong_kek, &repo_id, &slot_id, &wrapped).is_err());
    }

    #[test]
    fn kdf_params_caps_enforced() {
        assert!(KdfParams {
            memory_kib: MAX_ARGON2_MEMORY_KIB + 1,
            iterations: 1,
            parallelism: 1
        }
        .validate()
        .is_err());
        assert!(KdfParams {
            memory_kib: 8192,
            iterations: MAX_ARGON2_ITERATIONS + 1,
            parallelism: 1
        }
        .validate()
        .is_err());
    }
}
