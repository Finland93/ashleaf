//! C declarations of the libsodium functions. Only those the security specification uses.
//! The signatures are copied verbatim from the libsodium 1.0.22 headers
//! (third_party/libsodium/src/include/sodium/*.h).
//!
//! SECURITY-REVIEW: the types of every declaration match the header (size_t = usize,
//! unsigned long long = u64, char = c_char). A wrong type is a memory error.
#![allow(unsafe_code)]

use std::os::raw::{c_char, c_int, c_uchar, c_ulonglong, c_void};

pub const PWHASH_ALG_ARGON2ID13: c_int = 2;
pub const PWHASH_SALTBYTES: usize = 16;
pub const PWHASH_BYTES_MIN: usize = 16;
pub const PWHASH_OPSLIMIT_MIN: u64 = 1;
pub const PWHASH_MEMLIMIT_MIN: usize = 8192;
pub const HKDF_KEYBYTES: usize = 32;
pub const HKDF_BYTES_MAX: usize = 0xff * 32;
pub const AEAD_KEYBYTES: usize = 32;
pub const AEAD_NPUBBYTES: usize = 24;
pub const AEAD_ABYTES: usize = 16;
pub const HASH_SHA256_BYTES: usize = 32;
pub const HMACSHA256_BYTES: usize = 32;
pub const HMACSHA256_KEYBYTES: usize = 32;
pub const ED25519_SEEDBYTES: usize = 32;
pub const ED25519_PUBLICKEYBYTES: usize = 32;
pub const ED25519_SECRETKEYBYTES: usize = 64;
pub const ED25519_BYTES: usize = 64;
pub const HASH_SHA512_BYTES: usize = 64;
pub const X25519_BYTES: usize = 32;

extern "C" {
    pub fn crypto_hash_sha256(out: *mut c_uchar, input: *const c_uchar, inlen: c_ulonglong) -> c_int;

    pub fn crypto_auth_hmacsha256(
        out: *mut c_uchar,
        input: *const c_uchar,
        inlen: c_ulonglong,
        k: *const c_uchar,
    ) -> c_int;

    pub fn crypto_auth_hmacsha256_verify(
        h: *const c_uchar,
        input: *const c_uchar,
        inlen: c_ulonglong,
        k: *const c_uchar,
    ) -> c_int;

    pub fn crypto_sign_ed25519_seed_keypair(
        pk: *mut c_uchar,
        sk: *mut c_uchar,
        seed: *const c_uchar,
    ) -> c_int;

    pub fn crypto_sign_ed25519_detached(
        sig: *mut c_uchar,
        siglen_p: *mut c_ulonglong,
        m: *const c_uchar,
        mlen: c_ulonglong,
        sk: *const c_uchar,
    ) -> c_int;

    pub fn crypto_sign_ed25519_verify_detached(
        sig: *const c_uchar,
        m: *const c_uchar,
        mlen: c_ulonglong,
        pk: *const c_uchar,
    ) -> c_int;

    pub fn crypto_hash_sha512(out: *mut c_uchar, input: *const c_uchar, inlen: c_ulonglong) -> c_int;

    pub fn crypto_scalarmult_curve25519_base(q: *mut c_uchar, n: *const c_uchar) -> c_int;

    #[cfg(test)]
    pub fn crypto_scalarmult_ed25519_base_noclamp(q: *mut c_uchar, n: *const c_uchar) -> c_int;

    pub fn sodium_init() -> c_int;

    pub fn randombytes_buf(buf: *mut c_void, size: usize);

    pub fn crypto_pwhash(
        out: *mut c_uchar,
        outlen: c_ulonglong,
        passwd: *const c_char,
        passwdlen: c_ulonglong,
        salt: *const c_uchar,
        opslimit: c_ulonglong,
        memlimit: usize,
        alg: c_int,
    ) -> c_int;

    pub fn crypto_kdf_hkdf_sha256_extract(
        prk: *mut c_uchar,
        salt: *const c_uchar,
        salt_len: usize,
        ikm: *const c_uchar,
        ikm_len: usize,
    ) -> c_int;

    pub fn crypto_kdf_hkdf_sha256_expand(
        out: *mut c_uchar,
        out_len: usize,
        ctx: *const c_char,
        ctx_len: usize,
        prk: *const c_uchar,
    ) -> c_int;

    pub fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        c: *mut c_uchar,
        clen_p: *mut c_ulonglong,
        m: *const c_uchar,
        mlen: c_ulonglong,
        ad: *const c_uchar,
        adlen: c_ulonglong,
        nsec: *const c_uchar,
        npub: *const c_uchar,
        k: *const c_uchar,
    ) -> c_int;

    pub fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        m: *mut c_uchar,
        mlen_p: *mut c_ulonglong,
        nsec: *mut c_uchar,
        c: *const c_uchar,
        clen: c_ulonglong,
        ad: *const c_uchar,
        adlen: c_ulonglong,
        npub: *const c_uchar,
        k: *const c_uchar,
    ) -> c_int;
}
