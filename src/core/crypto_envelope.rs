//! Cryptographic evidence hermeticity, envelope encryption, and hardware verification.
//!
//! Provides zero-dependency ChaCha20 stream encryption, HMAC-SHA-256 authentication,
//! volatile memory zeroization, and CPUID hypervisor introspection.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params,
    kem::{Decapsulate, Encapsulate, EncapsulationKey},
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, w};

use crate::core::sha256::{hmac_sha256, sha256_hex};

/// Encrypted report envelope ensuring zero plaintext forensic data on target media.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EncryptedReportEnvelope {
    pub outrider_encrypted_envelope: bool,
    pub version: u32,
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ct_hex: Option<String>,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag_hex: String,
}

/// Canonical v3 quantum-safe passphrase cipher suite identifier (NIST FIPS 203 ML-KEM-1024).
pub const PQC_PASSPHRASE_CIPHER: &str = "Hybrid-ML-KEM-1024-HKDF-SHA256-AES-256-GCM";
/// Canonical v4 quantum-safe asymmetric hybrid cipher suite identifier.
pub const PQC_HYBRID_ASYM_CIPHER: &str = "Hybrid-X25519-ML-KEM-1024-AES-256-GCM";
const PBKDF2_ROUNDS_V3: u32 = 65_536;
const MLKEM1024_EK_LEN: usize = 1568;
const MLKEM1024_CT_LEN: usize = 1568;
const PQC_SEED_INFO_V3: &[u8] = b"outrider-mlkem1024-seed-v3";
const PQC_HYBRID_INFO_V3: &[u8] = b"outrider-hybrid-mlkem1024-aes256gcm-v3";
const PQC_HYBRID_INFO_V4: &[u8] = b"outrider-hybrid-x25519-mlkem1024-aes256gcm-v4";

/// Zeroizes memory in a slice using volatile writes so the compiler does not elide it.
#[inline(never)]
pub fn zeroize_slice(slice: &mut [u8]) {
    for byte in slice.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encrypts `plaintext_json` using ChaCha20 with an authenticated HMAC-SHA-256 seal.
///
/// Returns an encrypted JSON envelope.
#[allow(dead_code)]
pub fn encrypt_report_envelope(plaintext_json: &str, key_material: &[u8]) -> String {
    // Derive 32-byte cipher key and 32-byte HMAC key using SHA-256 domain separation
    let mut enc_key_input = key_material.to_vec();
    enc_key_input.extend_from_slice(b":outrider-enc-v1");
    let enc_key_hex = sha256_hex(&enc_key_input);
    let mut enc_key = hex_to_32bytes(&enc_key_hex);

    let mut mac_key_input = key_material.to_vec();
    mac_key_input.extend_from_slice(b":outrider-mac-v1");
    let mac_key_hex = sha256_hex(&mac_key_input);
    let mut mac_key = hex_to_32bytes(&mac_key_hex);

    let mut nonce = [0u8; 12];
    fill_csprng_bytes(&mut nonce).expect("OS CSPRNG failure generating envelope nonce");

    let mut ciphertext = plaintext_json.as_bytes().to_vec();
    chacha20_xor(&enc_key, &nonce, 1, &mut ciphertext);

    let mut mac_data = Vec::with_capacity(12 + ciphertext.len());
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&mac_key, &mac_data);

    // Securely wipe ephemeral key material from memory
    zeroize_slice(&mut enc_key);
    zeroize_slice(&mut mac_key);

    let envelope = EncryptedReportEnvelope {
        outrider_encrypted_envelope: true,
        version: 1,
        cipher: "ChaCha20-HMAC-SHA256".to_string(),
        ephemeral_pubkey_hex: None,
        salt_hex: None,
        kem_ct_hex: None,
        nonce_hex: bytes_to_hex(&nonce),
        ciphertext_hex: bytes_to_hex(&ciphertext),
        tag_hex: bytes_to_hex(&tag),
    };

    serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
}

/// Derives a 32-byte key via PBKDF2-HMAC-SHA256 (RFC 8018, block index 1).
fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    salt_block.zeroize();
    let mut out = u;
    for _ in 1..rounds {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    out
}

/// Deterministically derives a 64-byte `(d, z)` seed for ML-KEM-1024 from `(salt, classical_key)`.
fn derive_mlkem1024_seed(salt: &[u8], classical_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), classical_key);
    let mut okm = [0u8; 64];
    hk.expand(PQC_SEED_INFO_V3, &mut okm)
        .expect("64-byte HKDF output fits SHA-256");
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&okm[..32]);
    z.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (d, z)
}

/// Seals `plaintext_json` with Post-Quantum Hybrid `ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM`
/// (`version: 3`), protecting short passphrases with salted 65,536-round PBKDF2-HMAC-SHA256.
pub fn encrypt_report_envelope_pqc(plaintext_json: &str, passphrase: &[u8]) -> String {
    let mut salt = [0u8; 16];
    fill_csprng_bytes(&mut salt).expect("OS CSPRNG failure generating PQC salt");
    let mut nonce = [0u8; 12];
    fill_csprng_bytes(&mut nonce).expect("OS CSPRNG failure generating PQC nonce");

    let mut classical_key = pbkdf2_hmac_sha256_32(passphrase, &salt, PBKDF2_ROUNDS_V3);
    let (mut d, mut z) = derive_mlkem1024_seed(&salt, &classical_key);
    let (_dk, ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
    d.zeroize();
    z.zeroize();

    let (kem_ct, mut kem_ss) = ek
        .encapsulate(&mut OsRng)
        .expect("ML-KEM-1024 encapsulation is infallible");

    let mut ikm = Vec::with_capacity(kem_ss.len() + classical_key.len());
    ikm.extend_from_slice(kem_ss.as_slice());
    ikm.extend_from_slice(&classical_key);
    kem_ss.zeroize();
    classical_key.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    ikm.zeroize();
    let mut aes_key = [0u8; 32];
    hk.expand(PQC_HYBRID_INFO_V3, &mut aes_key)
        .expect("32-byte HKDF output fits SHA-256");

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
    aes_key.zeroize();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext_json.as_bytes())
        .expect("AES-256-GCM encryption failed");

    let envelope = EncryptedReportEnvelope {
        outrider_encrypted_envelope: true,
        version: 3,
        cipher: PQC_PASSPHRASE_CIPHER.to_string(),
        ephemeral_pubkey_hex: None,
        salt_hex: Some(bytes_to_hex(&salt)),
        kem_ct_hex: Some(bytes_to_hex(kem_ct.as_slice())),
        nonce_hex: bytes_to_hex(&nonce),
        ciphertext_hex: bytes_to_hex(&ciphertext),
        tag_hex: String::new(),
    };
    serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
}

/// Generates a Quantum-Safe Hybrid recipient identity keypair (`X25519 + NIST FIPS 203 ML-KEM-1024`).
///
/// Returns `(privkey_bundle_hex (192 chars / 96 bytes), pubkey_bundle_hex (3200 chars / 1600 bytes))`.
pub fn generate_hybrid_pqc_keypair() -> (String, String) {
    let mut x25519_priv = generate_ephemeral_scalar();
    let x25519_pub = x25519_public_key(&x25519_priv);

    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    fill_csprng_bytes(&mut d).expect("OS CSPRNG failure generating ML-KEM seed d");
    fill_csprng_bytes(&mut z).expect("OS CSPRNG failure generating ML-KEM seed z");

    let (_dk, ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
    let ek_bytes = ek.as_bytes();

    let mut priv_bundle = Vec::with_capacity(96);
    priv_bundle.extend_from_slice(&x25519_priv);
    priv_bundle.extend_from_slice(&d);
    priv_bundle.extend_from_slice(&z);
    let priv_hex = bytes_to_hex(&priv_bundle);

    x25519_priv.zeroize();
    d.zeroize();
    z.zeroize();
    priv_bundle.zeroize();

    let mut pub_bundle = Vec::with_capacity(32 + MLKEM1024_EK_LEN);
    pub_bundle.extend_from_slice(&x25519_pub);
    pub_bundle.extend_from_slice(ek_bytes.as_slice());
    let pub_hex = bytes_to_hex(&pub_bundle);

    (priv_hex, pub_hex)
}

/// Resolves a CLI/UI key argument from raw hex or `@path/to/keyfile`.
pub fn resolve_key_material_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(path) = trimmed.strip_prefix('@') {
        let content = std::fs::read_to_string(path.trim())
            .map_err(|e| format!("Failed reading key file '{}': {e}", path.trim()))?;
        Ok(content
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>())
    } else {
        Ok(trimmed
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>())
    }
}

/// Seals `plaintext_json` with Quantum-Safe Hybrid `X25519 + ML-KEM-1024 + AES-256-GCM`
/// (`version: 4`) using a 1600-byte (`x25519_pub[32] || mlkem1024_ek[1568]`) recipient key bundle.
pub fn encrypt_report_envelope_hybrid_pqc(
    plaintext_json: &str,
    recipient_bundle: &[u8],
) -> Result<String, String> {
    if recipient_bundle.len() != 32 + MLKEM1024_EK_LEN {
        return Err(format!(
            "Invalid Hybrid PQC public key length: expected {} bytes, got {}",
            32 + MLKEM1024_EK_LEN,
            recipient_bundle.len()
        ));
    }
    let mut x25519_pub = [0u8; 32];
    x25519_pub.copy_from_slice(&recipient_bundle[..32]);
    let ek_arr: ml_kem::Encoded<EncapsulationKey<MlKem1024Params>> = recipient_bundle[32..]
        .try_into()
        .map_err(|_| "Invalid ML-KEM-1024 encapsulation key encoding".to_string())?;
    let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(&ek_arr);

    let mut eph_scalar = generate_ephemeral_scalar();
    let eph_pub = x25519_public_key(&eph_scalar);
    let mut x25519_ss = x25519(&eph_scalar, &x25519_pub);
    eph_scalar.zeroize();

    let (kem_ct, mut kem_ss) = ek
        .encapsulate(&mut OsRng)
        .expect("ML-KEM-1024 encapsulation is infallible");

    let mut salt = [0u8; 16];
    fill_csprng_bytes(&mut salt).expect("OS CSPRNG failure generating hybrid PQC salt");
    let mut nonce = [0u8; 12];
    fill_csprng_bytes(&mut nonce).expect("OS CSPRNG failure generating hybrid PQC nonce");

    let mut ikm = Vec::with_capacity(x25519_ss.len() + kem_ss.len() + eph_pub.len() + 32);
    ikm.extend_from_slice(&x25519_ss);
    ikm.extend_from_slice(kem_ss.as_slice());
    ikm.extend_from_slice(&eph_pub);
    ikm.extend_from_slice(&x25519_pub);
    x25519_ss.zeroize();
    kem_ss.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    ikm.zeroize();
    let mut aes_key = [0u8; 32];
    hk.expand(PQC_HYBRID_INFO_V4, &mut aes_key)
        .expect("32-byte HKDF output fits SHA-256");

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
    aes_key.zeroize();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext_json.as_bytes())
        .map_err(|e| format!("AES-256-GCM encryption failed: {e}"))?;

    let envelope = EncryptedReportEnvelope {
        outrider_encrypted_envelope: true,
        version: 4,
        cipher: PQC_HYBRID_ASYM_CIPHER.to_string(),
        ephemeral_pubkey_hex: Some(bytes_to_hex(&eph_pub)),
        salt_hex: Some(bytes_to_hex(&salt)),
        kem_ct_hex: Some(bytes_to_hex(kem_ct.as_slice())),
        nonce_hex: bytes_to_hex(&nonce),
        ciphertext_hex: bytes_to_hex(&ciphertext),
        tag_hex: String::new(),
    };
    Ok(serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string()))
}

/// Standard base point u = 9 for Curve25519 (RFC 7748).
pub const BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Clamps scalar bits per RFC 7748 Section 5:
/// clear lowest 3 bits of byte 0, clear bit 7 of byte 31, set bit 6 of byte 31.
pub fn x25519_clamp(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

/// Generates an ephemeral scalar on hostile target endpoint using non-indexed runtime entropy.
/// Zero-dependency, zero host footprint, immediate volatile zeroization on completion.
/// Fills `dest` with cryptographically secure random bytes from the host OS CSPRNG.
///
/// Fails closed if OS entropy cannot be obtained rather than falling back to weak clocks/PIDs.
fn fill_csprng_bytes(dest: &mut [u8]) -> Result<(), String> {
    if dest.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut urandom = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        urandom
            .read_exact(dest)
            .map_err(|e| format!("failed reading CSPRNG bytes from /dev/urandom: {e}"))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in dest.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is valid mutable slice memory for `chunk.len()` bytes.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dest;
        Err("OS CSPRNG unsupported on this target platform".to_string())
    }
}

pub fn generate_ephemeral_scalar() -> [u8; 32] {
    let mut entropy = [0u8; 64];
    fill_csprng_bytes(&mut entropy).expect("OS CSPRNG failure generating ephemeral X25519 scalar");

    let hash_hex = sha256_hex(&entropy);
    let mut scalar = hex_to_32bytes(&hash_hex);
    x25519_clamp(&mut scalar);
    zeroize_slice(&mut entropy);
    scalar
}

const MASK51: u128 = (1u128 << 51) - 1;
const P4_0: u128 = 4 * ((1u128 << 51) - 19);
const P4_REST: u128 = 4 * ((1u128 << 51) - 1);

#[inline(always)]
fn fe_from_bytes(b: &[u8; 32]) -> [u128; 5] {
    let mut u = *b;
    u[31] &= 0x7f;
    let l0 = (u[0] as u64)
        | ((u[1] as u64) << 8)
        | ((u[2] as u64) << 16)
        | ((u[3] as u64) << 24)
        | ((u[4] as u64) << 32)
        | ((u[5] as u64) << 40)
        | (((u[6] as u64) & 0x07) << 48);
    let l1 = ((u[6] as u64) >> 3)
        | ((u[7] as u64) << 5)
        | ((u[8] as u64) << 13)
        | ((u[9] as u64) << 21)
        | ((u[10] as u64) << 29)
        | ((u[11] as u64) << 37)
        | (((u[12] as u64) & 0x3f) << 45);
    let l2 = ((u[12] as u64) >> 6)
        | ((u[13] as u64) << 2)
        | ((u[14] as u64) << 10)
        | ((u[15] as u64) << 18)
        | ((u[16] as u64) << 26)
        | ((u[17] as u64) << 34)
        | ((u[18] as u64) << 42)
        | (((u[19] as u64) & 0x01) << 50);
    let l3 = ((u[19] as u64) >> 1)
        | ((u[20] as u64) << 7)
        | ((u[21] as u64) << 15)
        | ((u[22] as u64) << 23)
        | ((u[23] as u64) << 31)
        | ((u[24] as u64) << 39)
        | (((u[25] as u64) & 0x0f) << 47);
    let l4 = ((u[25] as u64) >> 4)
        | ((u[26] as u64) << 4)
        | ((u[27] as u64) << 12)
        | ((u[28] as u64) << 20)
        | ((u[29] as u64) << 28)
        | ((u[30] as u64) << 36)
        | (((u[31] as u64) & 0x7f) << 44);
    [l0 as u128, l1 as u128, l2 as u128, l3 as u128, l4 as u128]
}

#[inline(always)]
fn fe_carry(h: &mut [u128; 5]) {
    let mut c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;

    c = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c;

    c = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c;

    c = h[3] >> 51;
    h[3] &= MASK51;
    h[4] += c;

    c = h[4] >> 51;
    h[4] &= MASK51;
    h[0] += c * 19;

    c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
}

fn fe_to_bytes(h: &[u128; 5]) -> [u8; 32] {
    let mut t = *h;
    fe_carry(&mut t);
    fe_carry(&mut t);

    let mut q = t;
    q[0] += 19;
    let mut c = q[0] >> 51;
    q[0] &= MASK51;
    q[1] += c;
    c = q[1] >> 51;
    q[1] &= MASK51;
    q[2] += c;
    c = q[2] >> 51;
    q[2] &= MASK51;
    q[3] += c;
    c = q[3] >> 51;
    q[3] &= MASK51;
    q[4] += c;
    let carry = q[4] >> 51;
    q[4] &= MASK51;

    if carry != 0 {
        t = q;
    }

    let mut out = [0u8; 32];
    let l0 = t[0] as u64;
    let l1 = t[1] as u64;
    let l2 = t[2] as u64;
    let l3 = t[3] as u64;
    let l4 = t[4] as u64;

    out[0] = l0 as u8;
    out[1] = (l0 >> 8) as u8;
    out[2] = (l0 >> 16) as u8;
    out[3] = (l0 >> 24) as u8;
    out[4] = (l0 >> 32) as u8;
    out[5] = (l0 >> 40) as u8;
    out[6] = ((l0 >> 48) | (l1 << 3)) as u8;
    out[7] = (l1 >> 5) as u8;
    out[8] = (l1 >> 13) as u8;
    out[9] = (l1 >> 21) as u8;
    out[10] = (l1 >> 29) as u8;
    out[11] = (l1 >> 37) as u8;
    out[12] = ((l1 >> 45) | (l2 << 6)) as u8;
    out[13] = (l2 >> 2) as u8;
    out[14] = (l2 >> 10) as u8;
    out[15] = (l2 >> 18) as u8;
    out[16] = (l2 >> 26) as u8;
    out[17] = (l2 >> 34) as u8;
    out[18] = (l2 >> 42) as u8;
    out[19] = ((l2 >> 50) | (l3 << 1)) as u8;
    out[20] = (l3 >> 7) as u8;
    out[21] = (l3 >> 15) as u8;
    out[22] = (l3 >> 23) as u8;
    out[23] = (l3 >> 31) as u8;
    out[24] = (l3 >> 39) as u8;
    out[25] = ((l3 >> 47) | (l4 << 4)) as u8;
    out[26] = (l4 >> 4) as u8;
    out[27] = (l4 >> 12) as u8;
    out[28] = (l4 >> 20) as u8;
    out[29] = (l4 >> 28) as u8;
    out[30] = (l4 >> 36) as u8;
    out[31] = (l4 >> 44) as u8;

    out
}

#[inline(always)]
fn fe_add(a: &[u128; 5], b: &[u128; 5]) -> [u128; 5] {
    let mut out = [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ];
    fe_carry(&mut out);
    out
}

#[inline(always)]
fn fe_sub(a: &[u128; 5], b: &[u128; 5]) -> [u128; 5] {
    let mut out = [
        (a[0] + P4_0) - b[0],
        (a[1] + P4_REST) - b[1],
        (a[2] + P4_REST) - b[2],
        (a[3] + P4_REST) - b[3],
        (a[4] + P4_REST) - b[4],
    ];
    fe_carry(&mut out);
    out
}

#[inline(always)]
fn fe_mul(a: &[u128; 5], b: &[u128; 5]) -> [u128; 5] {
    let mut r = [0u128; 9];
    for i in 0..5 {
        for j in 0..5 {
            r[i + j] += a[i] * b[j];
        }
    }
    let mut c = [
        r[0] + 19 * r[5],
        r[1] + 19 * r[6],
        r[2] + 19 * r[7],
        r[3] + 19 * r[8],
        r[4],
    ];
    fe_carry(&mut c);
    c
}

#[inline(always)]
fn fe_mul_scalar(a: &[u128; 5], s: u128) -> [u128; 5] {
    let mut out = [a[0] * s, a[1] * s, a[2] * s, a[3] * s, a[4] * s];
    fe_carry(&mut out);
    out
}

fn sqr_n(mut a: [u128; 5], n: usize) -> [u128; 5] {
    for _ in 0..n {
        a = fe_mul(&a, &a);
    }
    a
}

fn fe_pow225521(z: &[u128; 5]) -> [u128; 5] {
    let z2 = fe_mul(z, z);
    let z9 = fe_mul(&sqr_n(z2, 2), z);
    let z11 = fe_mul(&z9, &z2);
    let z2_5_0 = fe_mul(&sqr_n(z11, 1), &z9);
    let z2_10_0 = fe_mul(&sqr_n(z2_5_0, 5), &z2_5_0);
    let z2_20_0 = fe_mul(&sqr_n(z2_10_0, 10), &z2_10_0);
    let z2_40_0 = fe_mul(&sqr_n(z2_20_0, 20), &z2_20_0);
    let z2_50_0 = fe_mul(&sqr_n(z2_40_0, 10), &z2_10_0);
    let z2_100_0 = fe_mul(&sqr_n(z2_50_0, 50), &z2_50_0);
    let z2_200_0 = fe_mul(&sqr_n(z2_100_0, 100), &z2_100_0);
    let z2_250_0 = fe_mul(&sqr_n(z2_200_0, 50), &z2_50_0);
    let t = sqr_n(z2_250_0, 5);
    fe_mul(&t, &z11)
}

#[inline(always)]
fn fe_cswap(swap: u8, a: &mut [u128; 5], b: &mut [u128; 5]) {
    let mask = (0u128).wrapping_sub(swap as u128);
    for i in 0..5 {
        let dummy = mask & (a[i] ^ b[i]);
        a[i] ^= dummy;
        b[i] ^= dummy;
    }
}

/// Computes the X25519 Diffie-Hellman scalar multiplication (RFC 7748).
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    x25519_clamp(&mut clamped);

    let x_1 = fe_from_bytes(u_coord);
    let mut x_2 = [1u128, 0, 0, 0, 0];
    let mut z_2 = [0u128, 0, 0, 0, 0];
    let mut x_3 = x_1;
    let mut z_3 = [1u128, 0, 0, 0, 0];

    let mut swap: u8 = 0;

    for t in (0..=254).rev() {
        let byte_idx = t / 8;
        let bit_idx = t % 8;
        let k_t = (clamped[byte_idx] >> bit_idx) & 1;

        swap ^= k_t;
        fe_cswap(swap, &mut x_2, &mut x_3);
        fe_cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_mul(&a, &a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_mul(&b, &b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x_3, &z_3);
        let d = fe_sub(&x_3, &z_3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);

        let da_plus_cb = fe_add(&da, &cb);
        x_3 = fe_mul(&da_plus_cb, &da_plus_cb);

        let da_minus_cb = fe_sub(&da, &cb);
        let da_minus_cb_sq = fe_mul(&da_minus_cb, &da_minus_cb);
        z_3 = fe_mul(&x_1, &da_minus_cb_sq);

        x_2 = fe_mul(&aa, &bb);

        let a24 = 121665u128;
        let a24_e = fe_mul_scalar(&e, a24);
        let aa_plus_a24_e = fe_add(&aa, &a24_e);
        z_2 = fe_mul(&e, &aa_plus_a24_e);
    }

    fe_cswap(swap, &mut x_2, &mut x_3);
    fe_cswap(swap, &mut z_2, &mut z_3);

    let z_2_inv = fe_pow225521(&z_2);
    let result = fe_mul(&x_2, &z_2_inv);

    fe_to_bytes(&result)
}

/// Derives an X25519 public key from a private scalar using the RFC 7748 base point (u = 9).
pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, &BASE_POINT)
}

/// Asymmetrically encrypts `plaintext_json` for a recipient holding an X25519 public key.
///
/// Generates an ephemeral session key on the target endpoint, performs Diffie-Hellman
/// key exchange against `recipient_pubkey`, and encrypts with ChaCha20-HMAC-SHA256.
/// Zero private key material or plaintext data is persisted to target media.
pub fn encrypt_report_envelope_asymmetric(
    plaintext_json: &str,
    recipient_pubkey: &[u8; 32],
) -> String {
    // 1. Generate ephemeral private scalar and derive ephemeral public key
    let mut ephem_scalar = generate_ephemeral_scalar();
    let ephem_pubkey = x25519_public_key(&ephem_scalar);

    // 2. Compute shared secret: X25519(ephem_scalar, recipient_pubkey)
    let mut shared_secret = x25519(&ephem_scalar, recipient_pubkey);

    // 3. Derive symmetric key via domain-separated SHA-256
    let mut kdf_input = Vec::with_capacity(32 + 32 + 32 + 24);
    kdf_input.extend_from_slice(&shared_secret);
    kdf_input.extend_from_slice(&ephem_pubkey);
    kdf_input.extend_from_slice(recipient_pubkey);
    kdf_input.extend_from_slice(b":outrider-x25519-v2");

    let derived_key_hex = sha256_hex(&kdf_input);
    let mut derived_key = hex_to_32bytes(&derived_key_hex);

    let mut enc_key_input = derived_key.to_vec();
    enc_key_input.extend_from_slice(b":outrider-enc-v1");
    let enc_key_hex = sha256_hex(&enc_key_input);
    let mut enc_key = hex_to_32bytes(&enc_key_hex);

    let mut mac_key_input = derived_key.to_vec();
    mac_key_input.extend_from_slice(b":outrider-mac-v1");
    let mac_key_hex = sha256_hex(&mac_key_input);
    let mut mac_key = hex_to_32bytes(&mac_key_hex);

    // 4. Generate 12-byte CSPRNG nonce
    let mut nonce = [0u8; 12];
    fill_csprng_bytes(&mut nonce).expect("OS CSPRNG failure generating asymmetric envelope nonce");

    let mut ciphertext = plaintext_json.as_bytes().to_vec();
    chacha20_xor(&enc_key, &nonce, 1, &mut ciphertext);

    let mut mac_data = Vec::with_capacity(12 + ciphertext.len());
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&mac_key, &mac_data);

    // 5. Zeroize sensitive ephemeral materials immediately
    zeroize_slice(&mut ephem_scalar);
    zeroize_slice(&mut shared_secret);
    zeroize_slice(&mut derived_key);
    zeroize_slice(&mut enc_key);
    zeroize_slice(&mut mac_key);

    let envelope = EncryptedReportEnvelope {
        outrider_encrypted_envelope: true,
        version: 2,
        cipher: "X25519-ChaCha20-HMAC-SHA256".to_string(),
        ephemeral_pubkey_hex: Some(bytes_to_hex(&ephem_pubkey)),
        salt_hex: None,
        kem_ct_hex: None,
        nonce_hex: bytes_to_hex(&nonce),
        ciphertext_hex: bytes_to_hex(&ciphertext),
        tag_hex: bytes_to_hex(&tag),
    };

    serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
}

/// Asymmetrically encrypts `plaintext_json` using either:
/// - 32-byte X25519 public key (64 hex chars, v2 classical envelope), or
/// - 1600-byte Hybrid X25519 + ML-KEM-1024 public key bundle (3200 hex chars or `@path`, v4 quantum-safe envelope).
pub fn encrypt_report_envelope_asymmetric_hex(
    plaintext_json: &str,
    recipient_pubkey_hex: &str,
) -> Result<String, String> {
    let resolved = resolve_key_material_arg(recipient_pubkey_hex)?;
    let pubkey_bytes = hex_to_vec(&resolved)?;
    if pubkey_bytes.len() == 32 + MLKEM1024_EK_LEN {
        return encrypt_report_envelope_hybrid_pqc(plaintext_json, &pubkey_bytes);
    }
    if pubkey_bytes.len() != 32 {
        return Err(format!(
            "Invalid public key length: expected 32 bytes (X25519) or {} bytes (Hybrid X25519+ML-KEM-1024), got {} bytes",
            32 + MLKEM1024_EK_LEN,
            pubkey_bytes.len()
        ));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pubkey_bytes);
    Ok(encrypt_report_envelope_asymmetric(plaintext_json, &pubkey))
}

/// Asymmetrically decrypts a v2 X25519 (32-byte key) or v4 Hybrid X25519 + ML-KEM-1024 (96-byte seed) envelope.
/// Accepts raw hex or `@path`.
pub fn decrypt_report_envelope_asymmetric_hex(
    envelope_json: &str,
    recipient_privkey_hex: &str,
) -> Result<String, String> {
    let resolved = resolve_key_material_arg(recipient_privkey_hex)?;
    let mut privkey_bytes = hex_to_vec(&resolved)?;
    if privkey_bytes.len() == 96 {
        let mut bundle = [0u8; 96];
        bundle.copy_from_slice(&privkey_bytes);
        zeroize_slice(&mut privkey_bytes);
        let res = decrypt_report_envelope_hybrid_pqc(envelope_json, &bundle);
        bundle.zeroize();
        return res;
    }
    if privkey_bytes.len() != 32 {
        zeroize_slice(&mut privkey_bytes);
        return Err(format!(
            "Invalid private key length: expected 32 bytes (X25519) or 96 bytes (Hybrid X25519+ML-KEM-1024), got {} bytes",
            privkey_bytes.len()
        ));
    }
    let mut privkey = [0u8; 32];
    privkey.copy_from_slice(&privkey_bytes);
    zeroize_slice(&mut privkey_bytes);
    let res = decrypt_report_envelope_asymmetric(envelope_json, &privkey);
    zeroize_slice(&mut privkey);
    res
}

/// Decrypts a version 4 Quantum-Safe Hybrid (`X25519 + ML-KEM-1024 + AES-256-GCM`) envelope.
pub fn decrypt_report_envelope_hybrid_pqc(
    envelope_json: &str,
    recipient_priv_bundle: &[u8; 96],
) -> Result<String, String> {
    let envelope: EncryptedReportEnvelope =
        serde_json::from_str(envelope_json).map_err(|e| format!("Invalid envelope JSON: {e}"))?;

    if !envelope.outrider_encrypted_envelope || envelope.version != 4 {
        return Err("Unsupported envelope version for hybrid PQC decryption".into());
    }

    let ephem_pubkey_hex = envelope
        .ephemeral_pubkey_hex
        .as_ref()
        .ok_or_else(|| "Missing ephemeral_pubkey_hex in envelope".to_string())?;
    let ephem_pubkey_bytes = hex_to_vec(ephem_pubkey_hex)?;
    if ephem_pubkey_bytes.len() != 32 {
        return Err("Invalid ephemeral public key length".into());
    }
    let mut ephem_pub = [0u8; 32];
    ephem_pub.copy_from_slice(&ephem_pubkey_bytes);

    let salt_hex = envelope
        .salt_hex
        .as_ref()
        .ok_or_else(|| "Missing salt_hex in hybrid PQC envelope".to_string())?;
    let salt = hex_to_vec(salt_hex)?;
    let kem_ct_hex = envelope
        .kem_ct_hex
        .as_ref()
        .ok_or_else(|| "Missing kem_ct_hex in hybrid PQC envelope".to_string())?;
    let kem_ct_bytes = hex_to_vec(kem_ct_hex)?;
    if kem_ct_bytes.len() != MLKEM1024_CT_LEN {
        return Err("Invalid ML-KEM-1024 ciphertext length".into());
    }

    let nonce = hex_to_vec(&envelope.nonce_hex)?;
    if nonce.len() != 12 {
        return Err("Invalid nonce length".into());
    }
    let ciphertext = hex_to_vec(&envelope.ciphertext_hex)?;

    let mut x25519_priv = [0u8; 32];
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    x25519_priv.copy_from_slice(&recipient_priv_bundle[..32]);
    d.copy_from_slice(&recipient_priv_bundle[32..64]);
    z.copy_from_slice(&recipient_priv_bundle[64..96]);

    let x25519_pub = x25519_public_key(&x25519_priv);
    let mut x25519_ss = x25519(&x25519_priv, &ephem_pub);
    x25519_priv.zeroize();

    let (dk, _ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
    d.zeroize();
    z.zeroize();

    let ct: Ciphertext<MlKem1024> = kem_ct_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Malformed ML-KEM-1024 ciphertext".to_string())?;
    let mut kem_ss = dk
        .decapsulate(&ct)
        .map_err(|_| "ML-KEM-1024 decapsulation failed".to_string())?;

    let mut ikm = Vec::with_capacity(x25519_ss.len() + kem_ss.len() + 64);
    ikm.extend_from_slice(&x25519_ss);
    ikm.extend_from_slice(kem_ss.as_slice());
    ikm.extend_from_slice(&ephem_pub);
    ikm.extend_from_slice(&x25519_pub);
    x25519_ss.zeroize();
    kem_ss.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    ikm.zeroize();
    let mut aes_key = [0u8; 32];
    hk.expand(PQC_HYBRID_INFO_V4, &mut aes_key)
        .expect("32-byte HKDF output fits SHA-256");

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
    aes_key.zeroize();
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| "Authentication tag mismatch: data tampered or invalid private key")?;

    String::from_utf8(plaintext).map_err(|e| format!("Malformed decrypted UTF-8: {e}"))
}

/// Decrypts a version 2 asymmetric encrypted envelope using the recipient's X25519 private key.
#[allow(dead_code)]
pub fn decrypt_report_envelope_asymmetric(
    envelope_json: &str,
    recipient_privkey: &[u8; 32],
) -> Result<String, String> {
    let envelope: EncryptedReportEnvelope =
        serde_json::from_str(envelope_json).map_err(|e| format!("Invalid envelope JSON: {e}"))?;

    if !envelope.outrider_encrypted_envelope || envelope.version != 2 {
        return Err("Unsupported envelope version for asymmetric decryption".into());
    }

    let ephem_pubkey_hex = envelope
        .ephemeral_pubkey_hex
        .as_ref()
        .ok_or_else(|| "Missing ephemeral_pubkey_hex in envelope".to_string())?;
    let ephem_pubkey_bytes = hex_to_vec(ephem_pubkey_hex)?;
    if ephem_pubkey_bytes.len() != 32 {
        return Err("Invalid ephemeral public key length".into());
    }
    let mut ephem_pubkey = [0u8; 32];
    ephem_pubkey.copy_from_slice(&ephem_pubkey_bytes);

    let my_pubkey = x25519_public_key(recipient_privkey);

    // 1. Shared secret: X25519(recipient_privkey, ephem_pubkey)
    let mut shared_secret = x25519(recipient_privkey, &ephem_pubkey);

    // 2. Key derivation
    let mut kdf_input = Vec::with_capacity(32 + 32 + 32 + 24);
    kdf_input.extend_from_slice(&shared_secret);
    kdf_input.extend_from_slice(&ephem_pubkey);
    kdf_input.extend_from_slice(&my_pubkey);
    kdf_input.extend_from_slice(b":outrider-x25519-v2");

    let derived_key_hex = sha256_hex(&kdf_input);
    let mut derived_key = hex_to_32bytes(&derived_key_hex);

    let mut enc_key_input = derived_key.to_vec();
    enc_key_input.extend_from_slice(b":outrider-enc-v1");
    let enc_key_hex = sha256_hex(&enc_key_input);
    let mut enc_key = hex_to_32bytes(&enc_key_hex);

    let mut mac_key_input = derived_key.to_vec();
    mac_key_input.extend_from_slice(b":outrider-mac-v1");
    let mac_key_hex = sha256_hex(&mac_key_input);
    let mut mac_key = hex_to_32bytes(&mac_key_hex);

    let nonce = hex_to_vec(&envelope.nonce_hex)?;
    if nonce.len() != 12 {
        zeroize_slice(&mut shared_secret);
        zeroize_slice(&mut derived_key);
        zeroize_slice(&mut enc_key);
        zeroize_slice(&mut mac_key);
        return Err("Invalid nonce length".into());
    }
    let mut nonce_12 = [0u8; 12];
    nonce_12.copy_from_slice(&nonce);

    let mut ciphertext = hex_to_vec(&envelope.ciphertext_hex)?;
    let expected_tag = hex_to_vec(&envelope.tag_hex)?;

    let mut mac_data = Vec::with_capacity(12 + ciphertext.len());
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ciphertext);
    let actual_tag = hmac_sha256(&mac_key, &mac_data);

    zeroize_slice(&mut shared_secret);
    zeroize_slice(&mut derived_key);
    zeroize_slice(&mut mac_key);

    if expected_tag != actual_tag {
        zeroize_slice(&mut enc_key);
        return Err("Authentication tag mismatch: data tampered or invalid private key".into());
    }

    chacha20_xor(&enc_key, &nonce_12, 1, &mut ciphertext);
    zeroize_slice(&mut enc_key);

    String::from_utf8(ciphertext).map_err(|e| format!("Malformed decrypted UTF-8: {e}"))
}

/// Decrypts a passphrase-sealed envelope (`version: 1` ChaCha20-HMAC-SHA256 or
/// `version: 3` Quantum-Safe Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM).
#[allow(dead_code)]
pub fn decrypt_report_envelope(envelope_json: &str, key_material: &[u8]) -> Result<String, String> {
    let envelope: EncryptedReportEnvelope =
        serde_json::from_str(envelope_json).map_err(|e| format!("Invalid envelope JSON: {e}"))?;

    if !envelope.outrider_encrypted_envelope {
        return Err("Unsupported envelope version".into());
    }

    if envelope.version == 3 {
        let salt_hex = envelope
            .salt_hex
            .as_ref()
            .ok_or_else(|| "Missing salt_hex in v3 PQC envelope".to_string())?;
        let salt = hex_to_vec(salt_hex)?;
        let kem_ct_hex = envelope
            .kem_ct_hex
            .as_ref()
            .ok_or_else(|| "Missing kem_ct_hex in v3 PQC envelope".to_string())?;
        let kem_ct_bytes = hex_to_vec(kem_ct_hex)?;
        if kem_ct_bytes.len() != MLKEM1024_CT_LEN {
            return Err("Invalid ML-KEM-1024 ciphertext length".into());
        }
        let nonce = hex_to_vec(&envelope.nonce_hex)?;
        if nonce.len() != 12 {
            return Err("Invalid nonce length".into());
        }
        let ciphertext = hex_to_vec(&envelope.ciphertext_hex)?;

        let mut classical_key = pbkdf2_hmac_sha256_32(key_material, &salt, PBKDF2_ROUNDS_V3);
        let (mut d, mut z) = derive_mlkem1024_seed(&salt, &classical_key);
        let (dk, _ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
        d.zeroize();
        z.zeroize();

        let ct: Ciphertext<MlKem1024> = kem_ct_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "Malformed ML-KEM-1024 ciphertext".to_string())?;
        let mut kem_ss = dk
            .decapsulate(&ct)
            .map_err(|_| "ML-KEM-1024 decapsulation failed".to_string())?;

        let mut ikm = Vec::with_capacity(kem_ss.len() + classical_key.len());
        ikm.extend_from_slice(kem_ss.as_slice());
        ikm.extend_from_slice(&classical_key);
        kem_ss.zeroize();
        classical_key.zeroize();

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        ikm.zeroize();
        let mut aes_key = [0u8; 32];
        hk.expand(PQC_HYBRID_INFO_V3, &mut aes_key)
            .expect("32-byte HKDF output fits SHA-256");

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
        aes_key.zeroize();
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
            .map_err(|_| "Authentication tag mismatch: data tampered or invalid passphrase")?;

        return String::from_utf8(plaintext).map_err(|e| format!("Malformed decrypted UTF-8: {e}"));
    }

    if envelope.version != 1 {
        return Err("Unsupported envelope version".into());
    }

    let mut mac_key_input = key_material.to_vec();
    mac_key_input.extend_from_slice(b":outrider-mac-v1");
    let mac_key_hex = sha256_hex(&mac_key_input);
    let mut mac_key = hex_to_32bytes(&mac_key_hex);

    let nonce = hex_to_vec(&envelope.nonce_hex)?;
    if nonce.len() != 12 {
        zeroize_slice(&mut mac_key);
        return Err("Invalid nonce length".into());
    }
    let mut nonce_12 = [0u8; 12];
    nonce_12.copy_from_slice(&nonce);

    let mut ciphertext = hex_to_vec(&envelope.ciphertext_hex)?;
    let expected_tag = hex_to_vec(&envelope.tag_hex)?;

    let mut mac_data = Vec::with_capacity(12 + ciphertext.len());
    mac_data.extend_from_slice(&nonce);
    mac_data.extend_from_slice(&ciphertext);
    let actual_tag = hmac_sha256(&mac_key, &mac_data);
    zeroize_slice(&mut mac_key);

    if expected_tag != actual_tag {
        return Err("Authentication tag mismatch: data tampered or invalid key".into());
    }

    let mut enc_key_input = key_material.to_vec();
    enc_key_input.extend_from_slice(b":outrider-enc-v1");
    let enc_key_hex = sha256_hex(&enc_key_input);
    let mut enc_key = hex_to_32bytes(&enc_key_hex);

    chacha20_xor(&enc_key, &nonce_12, 1, &mut ciphertext);
    zeroize_slice(&mut enc_key);

    String::from_utf8(ciphertext).map_err(|e| format!("Malformed decrypted UTF-8: {e}"))
}

/// ChaCha20 encryption/decryption (RFC 8439).
/// Encrypts or decrypts `data` in-place using key, nonce, and initial block counter.
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut block_counter = counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, nonce, block_counter);
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        block_counter = block_counter.wrapping_add(1);
    }
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state = [0u32; 16];
    // Constants "expand 32-byte k"
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut working = state;
    for _ in 0..10 {
        // Column round
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal round
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut output = [0u8; 64];
    for i in 0..16 {
        let val = working[i].wrapping_add(state[i]);
        output[i * 4..i * 4 + 4].copy_from_slice(&val.to_le_bytes());
    }
    output
}

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Metadata describing active hypervisor, hardware isolation, and platform attestation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypervisorInfo {
    pub is_present: bool,
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vbs_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hvci_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_guard_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot_enabled: Option<bool>,
}

#[cfg(windows)]
unsafe fn read_dword_registry(root: HKEY, sub_key: PCWSTR, value_name: PCWSTR) -> Option<u32> {
    let mut h_key = HKEY::default();
    let res = unsafe { RegOpenKeyExW(root, sub_key, None, KEY_READ, &mut h_key) };
    if res.is_ok() {
        let mut data = 0u32;
        let mut data_size = std::mem::size_of::<u32>() as u32;
        let mut type_id = REG_VALUE_TYPE::default();

        let query_res = unsafe {
            RegQueryValueExW(
                h_key,
                value_name,
                None,
                Some(&mut type_id),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut data_size),
            )
        };

        let _ = unsafe { RegCloseKey(h_key) };

        if query_res.is_ok() {
            return Some(data);
        }
    }
    None
}

/// Checks for hypervisor presence, vendor signature, and platform hardware isolation.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub fn detect_hypervisor() -> HypervisorInfo {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__cpuid;

    let cpuid_1 = __cpuid(1);
    let is_present = (cpuid_1.ecx & (1 << 31)) != 0;

    let vendor = if is_present {
        let cpuid_hv = __cpuid(0x40000000);
        let mut sig_bytes = [0u8; 12];
        sig_bytes[0..4].copy_from_slice(&cpuid_hv.ebx.to_le_bytes());
        sig_bytes[4..8].copy_from_slice(&cpuid_hv.ecx.to_le_bytes());
        sig_bytes[8..12].copy_from_slice(&cpuid_hv.edx.to_le_bytes());

        let sig_str = String::from_utf8_lossy(&sig_bytes)
            .trim_matches('\0')
            .trim()
            .to_string();
        if sig_str.is_empty() {
            None
        } else {
            Some(sig_str)
        }
    } else {
        None
    };

    #[cfg(windows)]
    let (vbs_active, hvci_active, credential_guard_active, secure_boot_enabled) = unsafe {
        let vbs = read_dword_registry(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\DeviceGuard"),
            w!("EnableVirtualizationBasedSecurity"),
        )
        .map(|v| v == 1);

        let hvci = read_dword_registry(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"),
            w!("Enabled"),
        )
        .map(|v| v == 1);

        let cg = read_dword_registry(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Lsa"),
            w!("LsaCfgFlags"),
        )
        .map(|v| v == 1 || v == 2);

        let sb = read_dword_registry(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"),
            w!("UEFISecureBootEnabled"),
        )
        .map(|v| v == 1);

        (vbs, hvci, cg, sb)
    };

    #[cfg(not(windows))]
    let (vbs_active, hvci_active, credential_guard_active, secure_boot_enabled) =
        (None, None, None, None);

    HypervisorInfo {
        is_present,
        vendor,
        vbs_active,
        hvci_active,
        credential_guard_active,
        secure_boot_enabled,
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
pub fn detect_hypervisor() -> HypervisorInfo {
    HypervisorInfo::default()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_32bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(vec) = hex_to_vec(hex) {
        let copy_len = vec.len().min(32);
        out[..copy_len].copy_from_slice(&vec[..copy_len]);
    }
    out
}

fn hex_to_vec(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("Hex string has odd length".into());
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte =
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| format!("Invalid hex byte: {e}"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_rfc8439_test_vector() {
        // RFC 8439 Section 2.4.2 Block function test vector
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let counter = 1;
        let mut plaintext = [0u8; 64]; // encrypting all zeroes gives raw keystream
        chacha20_xor(&key, &nonce, counter, &mut plaintext);

        // Check first 4 bytes match RFC 8439 first block word (0x10f1e7e4 -> le bytes e4 e7 f1 10)
        assert_eq!(plaintext[0..4], [0x10, 0xf1, 0xe7, 0xe4]);
    }

    #[test]
    fn test_encrypted_envelope_roundtrip() {
        let secret_report = "{\"final_verdict\":\"Malicious\",\"threat_score\":95}";
        let key = b"ghost-operator-key-2026";

        let envelope = encrypt_report_envelope(secret_report, key);
        assert!(!envelope.contains("Malicious"));
        assert!(envelope.contains("outrider_encrypted_envelope"));

        let decrypted = decrypt_report_envelope(&envelope, key).expect("decryption succeeds");
        assert_eq!(decrypted, secret_report);

        // Wrong key fails tag verification
        assert!(decrypt_report_envelope(&envelope, b"wrong-key").is_err());
    }

    #[test]
    fn test_zeroize_slice() {
        let mut buffer = [0xAAu8; 32];
        zeroize_slice(&mut buffer);
        assert_eq!(buffer, [0u8; 32]);
    }

    #[test]
    fn test_detect_hypervisor_runs_without_panic() {
        let hv = detect_hypervisor();
        // Just verify execution without crashing
        let _ = hv.is_present;
    }

    #[test]
    fn test_hardware_attestation_fields() {
        let info = HypervisorInfo {
            vbs_active: Some(true),
            hvci_active: Some(true),
            credential_guard_active: Some(true),
            secure_boot_enabled: Some(true),
            ..Default::default()
        };
        let json = serde_json::to_string(&info).expect("serialize");
        assert!(json.contains("vbs_active"));
        assert!(json.contains("secure_boot_enabled"));
    }

    #[test]
    fn test_x25519_rfc7748_test_vector() {
        // RFC 7748 Section 6.1 Curve25519 Test Vectors
        let alice_priv_bytes =
            hex_to_vec("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
        let bob_priv_bytes =
            hex_to_vec("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").unwrap();

        let mut alice_priv = [0u8; 32];
        alice_priv.copy_from_slice(&alice_priv_bytes);
        let mut bob_priv = [0u8; 32];
        bob_priv.copy_from_slice(&bob_priv_bytes);

        let alice_pub = x25519_public_key(&alice_priv);
        let bob_pub = x25519_public_key(&bob_priv);

        assert_eq!(
            bytes_to_hex(&alice_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            bytes_to_hex(&bob_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared1 = x25519(&alice_priv, &bob_pub);
        let shared2 = x25519(&bob_priv, &alice_pub);

        assert_eq!(shared1, shared2);
        assert_eq!(
            bytes_to_hex(&shared1),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn test_asymmetric_envelope_roundtrip() {
        // Generate recipient analyst keypair
        let analyst_priv = generate_ephemeral_scalar();
        let analyst_pub = x25519_public_key(&analyst_priv);
        let analyst_pub_hex = bytes_to_hex(&analyst_pub);

        let secret_triage_data =
            "{\"target_host\":\"HOSTILE-DC01\",\"compromised_tokens\":3,\"verdict\":\"Critical\"}";

        // Triage agent on target encrypts with analyst's public key (ephemeral scalar generated inside)
        let sealed_envelope =
            encrypt_report_envelope_asymmetric_hex(secret_triage_data, &analyst_pub_hex)
                .expect("encryption with valid 64-char hex pubkey succeeds");

        assert!(!sealed_envelope.contains("HOSTILE-DC01"));
        assert!(sealed_envelope.contains("\"version\": 2"));
        assert!(sealed_envelope.contains("\"cipher\": \"X25519-ChaCha20-HMAC-SHA256\""));
        assert!(sealed_envelope.contains("ephemeral_pubkey_hex"));

        // Analyst decrypts with private key at base
        let decrypted = decrypt_report_envelope_asymmetric(&sealed_envelope, &analyst_priv)
            .expect("asymmetric decryption succeeds");

        assert_eq!(decrypted, secret_triage_data);
    }

    #[test]
    fn test_asymmetric_wrong_key_fails() {
        let analyst_priv = generate_ephemeral_scalar();
        let analyst_pub = x25519_public_key(&analyst_priv);
        let analyst_pub_hex = bytes_to_hex(&analyst_pub);

        let secret_data = "{\"triage\":\"sensitive\"}";
        let envelope =
            encrypt_report_envelope_asymmetric_hex(secret_data, &analyst_pub_hex).unwrap();

        // An impostor private key cannot decrypt and fails authentication tag check
        let impostor_priv = generate_ephemeral_scalar();
        let res = decrypt_report_envelope_asymmetric(&envelope, &impostor_priv);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Authentication tag mismatch"));
    }

    #[test]
    fn test_pqc_mlkem1024_passphrase_roundtrip_and_tamper_rejection() {
        let secret_report =
            "{\"verdict\":\"Critical\",\"quantum_safe\":false,\"findings\":[\"memfd\"]}";
        let passphrase = b"quantum-safe-operator-secret";

        let envelope = encrypt_report_envelope_pqc(secret_report, passphrase);
        assert!(!envelope.contains("memfd"));
        assert!(envelope.contains("\"version\": 3"));
        assert!(envelope.contains(PQC_PASSPHRASE_CIPHER));
        assert!(envelope.contains("kem_ct_hex"));
        assert!(envelope.contains("salt_hex"));

        let decrypted =
            decrypt_report_envelope(&envelope, passphrase).expect("v3 PQC decryption succeeds");
        assert_eq!(decrypted, secret_report);

        assert!(decrypt_report_envelope(&envelope, b"wrong-pass").is_err());

        let tampered = envelope.replace("\"version\": 3", "\"version\": 99");
        assert!(decrypt_report_envelope(&tampered, passphrase).is_err());
    }

    #[test]
    fn test_pqc_hybrid_x25519_mlkem1024_asymmetric_roundtrip() {
        let (priv_hex, pub_hex) = generate_hybrid_pqc_keypair();
        assert_eq!(priv_hex.len(), 192);
        assert_eq!(pub_hex.len(), 3200);

        let secret = "{\"host\":\"DC01\",\"carved_specimens\":2}";
        let sealed = encrypt_report_envelope_asymmetric_hex(secret, &pub_hex)
            .expect("hybrid PQC asymmetric encryption succeeds");
        assert!(!sealed.contains("DC01"));
        assert!(sealed.contains("\"version\": 4"));
        assert!(sealed.contains(PQC_HYBRID_ASYM_CIPHER));

        let decrypted = decrypt_report_envelope_asymmetric_hex(&sealed, &priv_hex)
            .expect("hybrid PQC asymmetric decryption succeeds");
        assert_eq!(decrypted, secret);

        let (wrong_priv, _) = generate_hybrid_pqc_keypair();
        let err = decrypt_report_envelope_asymmetric_hex(&sealed, &wrong_priv).unwrap_err();
        assert!(err.contains("Authentication tag mismatch"));
    }
}
