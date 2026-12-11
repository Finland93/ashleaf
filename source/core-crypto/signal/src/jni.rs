//! JNI interface for the Kotlin class `app.ashleaf.crypto.signal.NativeSignal`.
//!
//! Principles (as in ashleaf-sodium, review 01 K6):
//! - Kotlin provides every buffer, also the output. Native code creates no Java objects and no Strings.
//! - Inputs are copied into zeroing Rust buffers (`Zeroizing`).
//! - The output is sections `len(u32 BE) ‖ data` back to back. Return value = bytes written (≥ 0)
//!   or a negative error code. `SPACE` = buffer too small: Kotlin repeats the call with a
//!   larger buffer. Repeating is safe because the call is stateless (nothing is
//!   stored until Kotlin stores the returned state).
//!
//! SECURITY-REVIEW: JNI array length checks, zeroing, and no more exported symbols than
//! in this file (backdoor audit).
#![allow(unsafe_code)]

use crate::Error;
use jni_sys::{jbyte, jbyteArray, jclass, jint, jlong, jsize, JNIEnv};
use zeroize::Zeroizing;

const LEN_ERR: jint = Error::Length.jni_code();
/// Result buffer too small.
const SPACE: jint = -16;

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

unsafe fn length(env: *mut JNIEnv, arr: jbyteArray) -> Option<usize> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let fns = &**env;
    usize::try_from((fns.GetArrayLength?)(env, arr)).ok()
}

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

/// Assembles the sections and writes them to Java. Returns the length or an error code.
unsafe fn emit(env: *mut JNIEnv, out: jbyteArray, r: Result<Vec<&[u8]>, Error>) -> jint {
    let parts = match r {
        Ok(p) => p,
        Err(e) => return e.jni_code(),
    };
    let Some(cap) = length(env, out) else {
        return LEN_ERR;
    };
    let mut buf = Zeroizing::new(Vec::new());
    for p in parts {
        let Ok(n) = u32::try_from(p.len()) else {
            return Error::Internal.jni_code();
        };
        buf.extend_from_slice(&n.to_be_bytes());
        buf.extend_from_slice(p);
    }
    if buf.len() > cap {
        return SPACE;
    }
    let Ok(total) = jint::try_from(buf.len()) else {
        return Error::Internal.jni_code();
    };
    if !write(env, out, &buf) {
        return Error::Internal.jni_code();
    }
    total
}

fn now(ms: jlong) -> Result<u64, Error> {
    u64::try_from(ms).map_err(|_| Error::Length)
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_identityGenerate(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
) -> jint {
    let p = crate::identity_generate();
    emit(env, out, Ok(vec![&p[..]]))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_identityPublic(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
) -> jint {
    let Some(p) = read(env, pair) else {
        return LEN_ERR;
    };
    let r = crate::identity_public(&p);
    emit(env, out, r.as_ref().map(|v| vec![&v[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_prekeysGenerate(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
    now_ms: jlong,
) -> jint {
    let Some(p) = read(env, pair) else {
        return LEN_ERR;
    };
    let r = now(now_ms).and_then(|t| crate::prekeys_generate(&p, t));
    emit(
        env,
        out,
        r.as_ref()
            .map(|k| vec![&k.bundle[..], &k.signed[..], &k.kyber[..], &k.one_time[..]])
            .map_err(|e| *e),
    )
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_initiate(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
    peer: jbyteArray,
    bundle: jbyteArray,
    now_ms: jlong,
    plaintext: jbyteArray,
) -> jint {
    let (Some(p), Some(k), Some(b), Some(m)) = (read(env, pair), read(env, peer), read(env, bundle), read(env, plaintext))
    else {
        return LEN_ERR;
    };
    let r = now(now_ms).and_then(|t| crate::initiate(&p, &k, &b, t, &m));
    emit(env, out, r.as_ref().map(|s| vec![&s.session[..], &s.ciphertext[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_accept(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
    peer: jbyteArray,
    signed: jbyteArray,
    kyber: jbyteArray,
    one_time: jbyteArray,
    ciphertext: jbyteArray,
) -> jint {
    let (Some(p), Some(k), Some(s), Some(ky), Some(o), Some(c)) = (
        read(env, pair),
        read(env, peer),
        read(env, signed),
        read(env, kyber),
        read(env, one_time),
        read(env, ciphertext),
    ) else {
        return LEN_ERR;
    };
    let r = crate::accept(&p, &k, &s, &ky, &o, &c);
    emit(env, out, r.as_ref().map(|x| vec![&x.session[..], &x.plaintext[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_encrypt(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
    peer: jbyteArray,
    session: jbyteArray,
    plaintext: jbyteArray,
    now_ms: jlong,
) -> jint {
    let (Some(p), Some(k), Some(s), Some(m)) = (read(env, pair), read(env, peer), read(env, session), read(env, plaintext))
    else {
        return LEN_ERR;
    };
    let r = now(now_ms).and_then(|t| crate::encrypt(&p, &k, &s, &m, t));
    emit(env, out, r.as_ref().map(|x| vec![&x.session[..], &x.ciphertext[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_decrypt(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    pair: jbyteArray,
    peer: jbyteArray,
    session: jbyteArray,
    ciphertext: jbyteArray,
) -> jint {
    let (Some(p), Some(k), Some(s), Some(c)) = (read(env, pair), read(env, peer), read(env, session), read(env, ciphertext))
    else {
        return LEN_ERR;
    };
    let r = crate::decrypt(&p, &k, &s, &c);
    emit(env, out, r.as_ref().map(|x| vec![&x.session[..], &x.plaintext[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_fingerprint(
    env: *mut JNIEnv,
    _class: jclass,
    out: jbyteArray,
    local_id: jbyteArray,
    local_key: jbyteArray,
    remote_id: jbyteArray,
    remote_key: jbyteArray,
) -> jint {
    let (Some(li), Some(lk), Some(ri), Some(rk)) =
        (read(env, local_id), read(env, local_key), read(env, remote_id), read(env, remote_key))
    else {
        return LEN_ERR;
    };
    let r = crate::fingerprint(&li, &lk, &ri, &rk);
    emit(env, out, r.as_ref().map(|d| vec![&d[..]]).map_err(|e| *e))
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_crypto_signal_NativeSignal_envelopeKind(
    env: *mut JNIEnv,
    _class: jclass,
    bytes: jbyteArray,
) -> jint {
    let Some(b) = read(env, bytes) else {
        return LEN_ERR;
    };
    match crate::envelope_kind(&b) {
        Ok(k) => jint::from(k),
        Err(e) => e.jni_code(),
    }
}
