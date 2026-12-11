//! Thin, safe wrapper around libsodium (key hierarchy, review 01 K1/K3).
//!
//! No cryptographic primitive is implemented here (rule 1): every computation is
//! libsodium's. The wrapper checks lengths before each call, returns errors as values, never
//! panics, and zeroes its own intermediate buffers.

#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

mod ffi;
mod jni;

use zeroize::Zeroizing;

/// Errors. The values match the JNI return codes (as negatives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// libsodium initialisation failed.
    Init = 1,
    /// Input or output length is wrong.
    Length = 2,
    /// Computation failed (for example Argon2id ran out of memory).
    Failure = 3,
    /// Authentication failed: ciphertext, AAD or key does not match.
    Auth = 4,
}

impl Error {
    /// JNI return code (negative). The same numbering as in Kotlin `NativeSodium`.
    pub const fn jni_code(self) -> i32 {
        match self {
            Error::Init => -1,
            Error::Length => -2,
            Error::Failure => -3,
            Error::Auth => -4,
        }
    }
}

pub const ARGON2ID_SALT_BYTES: usize = ffi::PWHASH_SALTBYTES;
pub const HKDF_PRK_BYTES: usize = ffi::HKDF_KEYBYTES;
pub const AEAD_KEY_BYTES: usize = ffi::AEAD_KEYBYTES;
pub const AEAD_NONCE_BYTES: usize = ffi::AEAD_NPUBBYTES;
pub const AEAD_TAG_BYTES: usize = ffi::AEAD_ABYTES;
/// Extra length of an encrypted message: nonce + tag.
pub const AEAD_OVERHEAD: usize = AEAD_NONCE_BYTES + AEAD_TAG_BYTES;

fn ensure_init() -> Result<(), Error> {
    // sodium_init is thread-safe and idempotent: 0 = initialised, 1 = already initialised.
    #[allow(unsafe_code)]
    let r = unsafe { ffi::sodium_init() };
    if r < 0 {
        Err(Error::Init)
    } else {
        Ok(())
    }
}

/// Argon2id (libsodium `crypto_pwhash`, ALG_ARGON2ID13).
///
/// SECURITY-REVIEW: [CRYPTO] P = Argon2id(passcode, salt).
pub fn argon2id(
    out: &mut [u8],
    passwd: &[u8],
    salt: &[u8],
    opslimit: u64,
    memlimit: usize,
) -> Result<(), Error> {
    ensure_init()?;
    if out.len() < ffi::PWHASH_BYTES_MIN
        || salt.len() != ffi::PWHASH_SALTBYTES
        || opslimit < ffi::PWHASH_OPSLIMIT_MIN
        || memlimit < ffi::PWHASH_MEMLIMIT_MIN
    {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: lengths checked; out writable, the others readable; libsodium keeps no pointers.
    let r = unsafe {
        ffi::crypto_pwhash(
            out.as_mut_ptr(),
            out.len() as u64,
            passwd.as_ptr().cast(),
            passwd.len() as u64,
            salt.as_ptr(),
            opslimit,
            memlimit,
            ffi::PWHASH_ALG_ARGON2ID13,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Failure)
    }
}

/// HKDF-SHA256-Extract (RFC 5869), libsodium `crypto_kdf_hkdf_sha256_extract`.
///
/// SECURITY-REVIEW: [CRYPTO] MK = Extract(salt, P ‖ R), review 01 K1.
pub fn hkdf_extract(prk: &mut [u8], salt: &[u8], ikm: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if prk.len() != ffi::HKDF_KEYBYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: prk 32 bytes; salt and ikm readable with the given length.
    let r = unsafe {
        ffi::crypto_kdf_hkdf_sha256_extract(
            prk.as_mut_ptr(),
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(prk);
        Err(Error::Failure)
    }
}

/// HKDF-SHA256-Expand (RFC 5869), libsodium `crypto_kdf_hkdf_sha256_expand`.
///
/// SECURITY-REVIEW: [CRYPTO] K_db / K_check = Expand(MK, label), review 01 K1.
pub fn hkdf_expand(out: &mut [u8], prk: &[u8], info: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if prk.len() != ffi::HKDF_KEYBYTES || out.is_empty() || out.len() > ffi::HKDF_BYTES_MAX {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: out writable (1..=8160 bytes); prk 32 bytes; info readable.
    let r = unsafe {
        ffi::crypto_kdf_hkdf_sha256_expand(
            out.as_mut_ptr(),
            out.len(),
            info.as_ptr().cast(),
            info.len(),
            prk.as_ptr(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Failure)
    }
}

fn sealed_len(plaintext_len: usize) -> Result<usize, Error> {
    plaintext_len
        .checked_add(AEAD_OVERHEAD)
        .ok_or(Error::Length)
}

/// XChaCha20-Poly1305 with a given nonce. Only for test vectors and `aead_encrypt`.
/// Result: `nonce ‖ ciphertext ‖ tag` is written to `out`.
fn aead_encrypt_with_nonce(
    out: &mut [u8],
    key: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    nonce: &[u8],
) -> Result<(), Error> {
    ensure_init()?;
    if key.len() != AEAD_KEY_BYTES
        || nonce.len() != AEAD_NONCE_BYTES
        || out.len() != sealed_len(plaintext.len())?
    {
        return Err(Error::Length);
    }
    let (out_nonce, out_ct) = out.split_at_mut(AEAD_NONCE_BYTES);
    out_nonce.copy_from_slice(nonce);
    let mut clen: u64 = 0;
    #[allow(unsafe_code)]
    // SAFETY: out_ct = length(plaintext) + 16 bytes; key 32; nonce 24; nsec NULL (libsodium requires it).
    let r = unsafe {
        ffi::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out_ct.as_mut_ptr(),
            &mut clen,
            plaintext.as_ptr(),
            plaintext.len() as u64,
            ad.as_ptr(),
            ad.len() as u64,
            std::ptr::null(),
            out_nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if r == 0 && clen == out_ct.len() as u64 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Failure)
    }
}

/// XChaCha20-Poly1305 with a random 24-byte nonce (libsodium `randombytes_buf`).
///
/// SECURITY-REVIEW: [CRYPTO] per-message encryption, review 01 K3. The nonce is always drawn
/// here; the caller cannot pass a nonce, so reuse is not possible.
pub fn aead_encrypt(out: &mut [u8], key: &[u8], ad: &[u8], plaintext: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    let mut nonce = Zeroizing::new([0u8; AEAD_NONCE_BYTES]);
    #[allow(unsafe_code)]
    // SAFETY: nonce is a writable 24-byte buffer.
    unsafe {
        ffi::randombytes_buf(nonce.as_mut_ptr().cast(), AEAD_NONCE_BYTES)
    };
    aead_encrypt_with_nonce(out, key, ad, plaintext, nonce.as_ref())
}

/// Decrypts `nonce ‖ ciphertext ‖ tag`. A wrong key, AAD or modified data = `Error::Auth`,
/// and nothing is left in `out`.
pub fn aead_decrypt(out: &mut [u8], key: &[u8], ad: &[u8], sealed: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if key.len() != AEAD_KEY_BYTES
        || sealed.len() < AEAD_OVERHEAD
        || sealed_len(out.len())? != sealed.len()
    {
        return Err(Error::Length);
    }
    let (nonce, ct) = sealed.split_at(AEAD_NONCE_BYTES);
    let mut mlen: u64 = 0;
    #[allow(unsafe_code)]
    // SAFETY: out = length(ct) - 16 bytes; key 32; nonce 24; nsec NULL.
    let r = unsafe {
        ffi::crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.as_mut_ptr(),
            &mut mlen,
            std::ptr::null_mut(),
            ct.as_ptr(),
            ct.len() as u64,
            ad.as_ptr(),
            ad.len() as u64,
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if r == 0 && mlen == out.len() as u64 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Auth)
    }
}

pub const SHA256_BYTES: usize = ffi::HASH_SHA256_BYTES;
pub const HMAC_BYTES: usize = ffi::HMACSHA256_BYTES;
pub const HMAC_KEY_BYTES: usize = ffi::HMACSHA256_KEYBYTES;
pub const ED25519_SEED_BYTES: usize = ffi::ED25519_SEEDBYTES;
pub const ED25519_PUBLIC_BYTES: usize = ffi::ED25519_PUBLICKEYBYTES;
pub const ED25519_SIG_BYTES: usize = ffi::ED25519_BYTES;

/// SHA-256 (libsodium `crypto_hash_sha256`).
///
/// SECURITY-REVIEW: [CRYPTO] pairing transcript and BIP39 checksum, review 02.
pub fn sha256(out: &mut [u8], input: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if out.len() != SHA256_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: out 32 bytes; input readable with the given length.
    let r = unsafe { ffi::crypto_hash_sha256(out.as_mut_ptr(), input.as_ptr(), input.len() as u64) };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::Failure)
    }
}

/// HMAC-SHA256 with a 32-byte key (libsodium `crypto_auth_hmacsha256`).
///
/// SECURITY-REVIEW: [CRYPTO] transcript authentication with K_pair, review 02 section 5.
pub fn hmac_sha256(out: &mut [u8], key: &[u8], input: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if out.len() != HMAC_BYTES || key.len() != HMAC_KEY_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: out 32, key 32 bytes; input readable.
    let r = unsafe {
        ffi::crypto_auth_hmacsha256(out.as_mut_ptr(), input.as_ptr(), input.len() as u64, key.as_ptr())
    };
    if r == 0 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Failure)
    }
}

/// Verifies HMAC-SHA256 in constant time (libsodium `crypto_auth_hmacsha256_verify`).
/// A wrong tag = `Error::Auth`.
pub fn hmac_sha256_verify(tag: &[u8], key: &[u8], input: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if tag.len() != HMAC_BYTES || key.len() != HMAC_KEY_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: tag 32, key 32 bytes; input readable.
    let r = unsafe {
        ffi::crypto_auth_hmacsha256_verify(tag.as_ptr(), input.as_ptr(), input.len() as u64, key.as_ptr())
    };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::Auth)
    }
}

/// Computes the 64-byte secret key from the seed into a zeroing buffer.
fn ed25519_keypair(seed: &[u8]) -> Result<([u8; ED25519_PUBLIC_BYTES], Zeroizing<[u8; ffi::ED25519_SECRETKEYBYTES]>), Error> {
    if seed.len() != ED25519_SEED_BYTES {
        return Err(Error::Length);
    }
    let mut pk = [0u8; ED25519_PUBLIC_BYTES];
    let mut sk = Zeroizing::new([0u8; ffi::ED25519_SECRETKEYBYTES]);
    #[allow(unsafe_code)]
    // SAFETY: pk 32, sk 64, seed 32 bytes.
    let r = unsafe { ffi::crypto_sign_ed25519_seed_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if r == 0 {
        Ok((pk, sk))
    } else {
        Err(Error::Failure)
    }
}

/// Ed25519 public key from a 32-byte seed (libsodium `crypto_sign_ed25519_seed_keypair`).
///
/// SECURITY-REVIEW: [CRYPTO] identity key, review 02 section 2. The secret key
/// exists only for the duration of this call and is zeroed.
pub fn ed25519_public(out: &mut [u8], seed: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if out.len() != ED25519_PUBLIC_BYTES {
        return Err(Error::Length);
    }
    let (pk, _sk) = ed25519_keypair(seed)?;
    out.copy_from_slice(&pk);
    Ok(())
}

/// Ed25519 signature with a seed (libsodium `crypto_sign_ed25519_detached`).
pub fn ed25519_sign(sig: &mut [u8], seed: &[u8], msg: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if sig.len() != ED25519_SIG_BYTES {
        return Err(Error::Length);
    }
    let (_pk, sk) = ed25519_keypair(seed)?;
    let mut siglen: u64 = 0;
    #[allow(unsafe_code)]
    // SAFETY: sig 64 bytes; msg readable; sk 64 bytes.
    let r = unsafe {
        ffi::crypto_sign_ed25519_detached(sig.as_mut_ptr(), &mut siglen, msg.as_ptr(), msg.len() as u64, sk.as_ptr())
    };
    if r == 0 && siglen == ED25519_SIG_BYTES as u64 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(sig);
        Err(Error::Failure)
    }
}

/// Ed25519 verification (libsodium `crypto_sign_ed25519_verify_detached`). Invalid = `Error::Auth`.
pub fn ed25519_verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if sig.len() != ED25519_SIG_BYTES || pk.len() != ED25519_PUBLIC_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: sig 64, pk 32 bytes; msg readable.
    let r = unsafe {
        ffi::crypto_sign_ed25519_verify_detached(sig.as_ptr(), msg.as_ptr(), msg.len() as u64, pk.as_ptr())
    };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::Auth)
    }
}

pub const ED25519_EXPANDED_BYTES: usize = ffi::HASH_SHA512_BYTES;
pub const X25519_BYTES: usize = ffi::X25519_BYTES;

/// Ed25519 seed expansion, RFC 8032 section 5.1.5: `h = SHA-512(seed)`, the first half is clamped
/// (`h[0] &= 248; h[31] &= 127; h[31] |= 64`). Result = clamped scalar ‖ PRF secret, which is
/// the `ED25519-V3` key format of the Tor control port (review 06 section 4, I1).
///
/// SECURITY-REVIEW: [CRYPTO] not a new primitive: SHA-512 is libsodium's, clamping is the standard's
/// three bit operations. Test: scalar × B = libsodium's public key.
pub fn ed25519_expand(out: &mut [u8], seed: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if out.len() != ED25519_EXPANDED_BYTES || seed.len() != ED25519_SEED_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: out 64 bytes, seed 32 bytes.
    let r = unsafe { ffi::crypto_hash_sha512(out.as_mut_ptr(), seed.as_ptr(), seed.len() as u64) };
    if r != 0 {
        zeroize::Zeroize::zeroize(out);
        return Err(Error::Failure);
    }
    if let (Some(first), Some(last)) = (out.first().copied(), out.get(31).copied()) {
        if let Some(b) = out.first_mut() {
            *b = first & 248;
        }
        if let Some(b) = out.get_mut(31) {
            *b = (last & 127) | 64;
        }
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Length)
    }
}

/// X25519 public key (libsodium `crypto_scalarmult_curve25519_base`, RFC 7748).
///
/// SECURITY-REVIEW: [CRYPTO] onion client auth, review 06 section 4.
pub fn x25519_public(out: &mut [u8], secret: &[u8]) -> Result<(), Error> {
    ensure_init()?;
    if out.len() != X25519_BYTES || secret.len() != X25519_BYTES {
        return Err(Error::Length);
    }
    #[allow(unsafe_code)]
    // SAFETY: out and secret 32 bytes.
    let r = unsafe { ffi::crypto_scalarmult_curve25519_base(out.as_mut_ptr(), secret.as_ptr()) };
    if r == 0 {
        Ok(())
    } else {
        zeroize::Zeroize::zeroize(out);
        Err(Error::Failure)
    }
}

#[cfg(test)]
mod tests;
