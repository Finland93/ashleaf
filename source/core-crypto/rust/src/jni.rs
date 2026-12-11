//! JNI interface for the Kotlin class `app.ashleaf.crypto.NativeSodium`.
//!
//! Principles (review 01 K6):
//! - Kotlin provides every buffer, also the output. Native code creates no Java objects and no Strings.
//! - Inputs are copied with `GetByteArrayRegion` into Rust buffers that are zeroed when
//!   dropped (`Zeroizing`). The output is written with `SetByteArrayRegion`.
//! - Return value 0 = success, negative = an `Error` code. No exceptions, no panics.
//!
//! SECURITY-REVIEW: JNI array length checks and zeroing.
#![allow(unsafe_code)]

use crate::Error;
use jni_sys::{jbyte, jbyteArray, jclass, jint, jlong, jsize, JNIEnv};
use zeroize::Zeroizing;

const LEN_ERR: jint = Error::Length.jni_code();

fn code(r: Result<(), Error>) -> jint {
    match r {
        Ok(()) => 0,
        Err(e) => e.jni_code(),
    }
}

/// Copies a Java array into a zeroing Rust buffer.
///
/// SAFETY: `env` is a valid pointer given by the JVM for the duration of this call.
unsafe fn read(env: *mut JNIEnv, arr: jbyteArray) -> Option<Zeroizing<Vec<u8>>> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let fns = &**env;
    let len = (fns.GetArrayLength?)(env, arr);
    let n = usize::try_from(len).ok()?;
    let mut buf = Zeroizing::new(vec![0u8; n]);
    if n > 0 {
        (fns.GetByteArrayRegion?)(env, arr, 0, len, buf.as_mut_ptr().cast::<jbyte>());
        if (fns.ExceptionCheck?)(env) != 0 {
            return None;
        }
    }
    Some(buf)
}

/// Length of a Java array, or None.
unsafe fn length(env: *mut JNIEnv, arr: jbyteArray) -> Option<usize> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let fns = &**env;
    usize::try_from((fns.GetArrayLength?)(env, arr)).ok()
}

/// Writes a buffer into a Java array whose length has already been checked.
unsafe fn write(env: *mut JNIEnv, arr: jbyteArray, data: &[u8]) -> bool {
    let fns = &**env;
    let Ok(len) = jsize::try_from(data.len()) else {
        return false;
    };
    let (Some(set), Some(check)) = (fns.SetByteArrayRegion, fns.ExceptionCheck) else {
        return false;
    };
    if len > 0 {
        set(env, arr, 0, len, data.as_ptr().cast::<jbyte>());
    }
    check(env) == 0
}

/// Runs the computation into a Rust result buffer and copies it to Java only on success.
unsafe fn with_out(
    env: *mut JNIEnv,
    out: jbyteArray,
    f: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) -> jint {
    let Some(n) = length(env, out) else {
        return LEN_ERR;
    };
    let mut buf = Zeroizing::new(vec![0u8; n]);
    let r = f(buf.as_mut_slice());
    if r.is_ok() && !write(env, out, &buf) {
        return Error::Failure.jni_code();
    }
    code(r)
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_argon2id(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    passwd: jbyteArray,
    salt: jbyteArray,
    opslimit: jlong,
    memlimit: jlong,
) -> jint {
    let (Some(p), Some(s)) = (read(env, passwd), read(env, salt)) else {
        return LEN_ERR;
    };
    let (Ok(ops), Ok(mem)) = (u64::try_from(opslimit), usize::try_from(memlimit)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::argon2id(o, &p, &s, ops, mem))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_hkdfExtract(
    env: *mut JNIEnv,
    _class: jclass,
    prk: jbyteArray,
    salt: jbyteArray,
    ikm: jbyteArray,
) -> jint {
    let (Some(s), Some(k)) = (read(env, salt), read(env, ikm)) else {
        return LEN_ERR;
    };
    with_out(env, prk, |o| crate::hkdf_extract(o, &s, &k))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_hkdfExpand(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    prk: jbyteArray,
    info: jbyteArray,
) -> jint {
    let (Some(p), Some(i)) = (read(env, prk), read(env, info)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::hkdf_expand(o, &p, &i))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_aeadEncrypt(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    key: jbyteArray,
    ad: jbyteArray,
    plaintext: jbyteArray,
) -> jint {
    let (Some(k), Some(a), Some(m)) = (read(env, key), read(env, ad), read(env, plaintext)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::aead_encrypt(o, &k, &a, &m))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_aeadDecrypt(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    key: jbyteArray,
    ad: jbyteArray,
    sealed: jbyteArray,
) -> jint {
    let (Some(k), Some(a), Some(c)) = (read(env, key), read(env, ad), read(env, sealed)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::aead_decrypt(o, &k, &a, &c))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_sha256(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    input: jbyteArray,
) -> jint {
    let Some(i) = read(env, input) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::sha256(o, &i))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_hmacSha256(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    key: jbyteArray,
    input: jbyteArray,
) -> jint {
    let (Some(k), Some(i)) = (read(env, key), read(env, input)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::hmac_sha256(o, &k, &i))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_hmacSha256Verify(
    env: *mut JNIEnv,
    _class: jclass,
    tag: jbyteArray,
    key: jbyteArray,
    input: jbyteArray,
) -> jint {
    let (Some(t), Some(k), Some(i)) = (read(env, tag), read(env, key), read(env, input)) else {
        return LEN_ERR;
    };
    code(crate::hmac_sha256_verify(&t, &k, &i))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_ed25519Public(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    seed: jbyteArray,
) -> jint {
    let Some(s) = read(env, seed) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::ed25519_public(o, &s))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_ed25519Sign(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    seed: jbyteArray,
    msg: jbyteArray,
) -> jint {
    let (Some(s), Some(m)) = (read(env, seed), read(env, msg)) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::ed25519_sign(o, &s, &m))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_ed25519Verify(
    env: *mut JNIEnv,
    _class: jclass,
    sig: jbyteArray,
    msg: jbyteArray,
    pk: jbyteArray,
) -> jint {
    let (Some(s), Some(m), Some(p)) = (read(env, sig), read(env, msg), read(env, pk)) else {
        return LEN_ERR;
    };
    code(crate::ed25519_verify(&s, &m, &p))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_ed25519Expand(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    seed: jbyteArray,
) -> jint {
    let Some(s) = read(env, seed) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::ed25519_expand(o, &s))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_NativeSodium_x25519Public(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    secret: jbyteArray,
) -> jint {
    let Some(s) = read(env, secret) else {
        return LEN_ERR;
    };
    with_out(env, out, |o| crate::x25519_public(o, &s))
}
