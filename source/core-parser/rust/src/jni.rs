//! JNI interface for the Kotlin class `app.ashleaf.parser.NativeParser`.
//!
//! Kotlin provides the input and the output array. Native code creates no Java objects. Return value 0 = valid,
//! negative = an `Error` code. No exceptions, no panics.
//!
//! SECURITY-REVIEW: JNI array length checks; the input copy is overwritten
//! (`write_volatile`) before release, because the message contains a connection seed.
#![allow(unsafe_code)]

use crate::attest;
use crate::frame;
use crate::pairing::{self, Kind};
use crate::record;
use crate::signed;
use crate::Error;
use jni_sys::{jbyte, jbyteArray, jclass, jint, jintArray, jlong, jlongArray, jsize, JNIEnv};

const LEN_ERR: jint = Error::Length.jni_code();
const LAYOUT_LEN: usize = pairing::LAYOUT_FIELDS;

struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: b is a valid &mut u8.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// SAFETY: `env` is a valid pointer given by the JVM for the duration of this call.
unsafe fn read(env: *mut JNIEnv, arr: jbyteArray) -> Option<Wiped> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let fns = &**env;
    let len = (fns.GetArrayLength?)(env, arr);
    let n = usize::try_from(len).ok()?;
    let mut buf = Wiped(vec![0u8; n]);
    if n > 0 {
        (fns.GetByteArrayRegion?)(env, arr, 0, len, buf.0.as_mut_ptr().cast::<jbyte>());
        if (fns.ExceptionCheck?)(env) != 0 {
            return None;
        }
    }
    Some(buf)
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_parser_NativeParser_parsePairing(
    env: *mut JNIEnv,
    _class: jclass,
    msg: jbyteArray,
    kind: jint,
    out: jintArray,
) -> jint {
    let Some(m) = read(env, msg) else {
        return LEN_ERR;
    };
    let k = match Kind::from_code(kind) {
        Ok(k) => k,
        Err(e) => return e.jni_code(),
    };
    let layout = match pairing::parse(&m.0, k) {
        Ok(l) => l,
        Err(e) => return e.jni_code(),
    };
    let fns = &**env;
    let (Some(get_len), Some(set), Some(check)) = (
        fns.GetArrayLength,
        fns.SetIntArrayRegion,
        fns.ExceptionCheck,
    ) else {
        return LEN_ERR;
    };
    if out.is_null() || usize::try_from(get_len(env, out)).ok() != Some(LAYOUT_LEN) {
        return LEN_ERR;
    }
    let mut vals = [0 as jint; LAYOUT_LEN];
    for (v, x) in vals.iter_mut().zip(layout.to_array()) {
        let Ok(i) = jint::try_from(x) else {
            return LEN_ERR;
        };
        *v = i;
    }
    let Ok(n) = jsize::try_from(LAYOUT_LEN) else {
        return LEN_ERR;
    };
    set(env, out, 0, n, vals.as_ptr());
    if check(env) != 0 {
        return LEN_ERR;
    }
    0
}

/// Inner frame. `out` = [type, counter, body_off, body_len] (`frame::FRAME_FIELDS`).
/// The counter is u64; Kotlin treats it as unsigned.
#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_parser_NativeParser_parseFrame(
    env: *mut JNIEnv,
    _class: jclass,
    bytes: jbyteArray,
    out: jlongArray,
) -> jint {
    let Some(b) = read(env, bytes) else {
        return LEN_ERR;
    };
    let f = match frame::parse(&b.0) {
        Ok(f) => f,
        Err(e) => return e.jni_code(),
    };
    let fns = &**env;
    let (Some(get_len), Some(set), Some(check)) = (
        fns.GetArrayLength,
        fns.SetLongArrayRegion,
        fns.ExceptionCheck,
    ) else {
        return LEN_ERR;
    };
    if out.is_null() || usize::try_from(get_len(env, out)).ok() != Some(frame::FRAME_FIELDS) {
        return LEN_ERR;
    }
    let vals: [jlong; frame::FRAME_FIELDS] = f.to_array().map(|x| x as jlong);
    let Ok(n) = jsize::try_from(frame::FRAME_FIELDS) else {
        return LEN_ERR;
    };
    set(env, out, 0, n, vals.as_ptr());
    if check(env) != 0 {
        return LEN_ERR;
    }
    0
}

/// Chunked signed message (A23). `input` = (u16 BE length ‖ SIGNED_PART body)*,
/// `out` = [msg_id, inner_type, payload_off, payload_len, ed_off, ml_off, total_len].
#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_parser_NativeParser_assembleSigned(
    env: *mut JNIEnv,
    _class: jclass,
    input: jbyteArray,
    out: jlongArray,
) -> jint {
    let Some(b) = read(env, input) else {
        return LEN_ERR;
    };
    let a = match signed::assemble(&b.0) {
        Ok(a) => a,
        Err(e) => return e.jni_code(),
    };
    let fns = &**env;
    let (Some(get_len), Some(set), Some(check)) = (
        fns.GetArrayLength,
        fns.SetLongArrayRegion,
        fns.ExceptionCheck,
    ) else {
        return LEN_ERR;
    };
    if out.is_null() || usize::try_from(get_len(env, out)).ok() != Some(signed::SIGNED_FIELDS) {
        return LEN_ERR;
    }
    let vals: [jlong; signed::SIGNED_FIELDS] = a.to_array().map(|x| x as jlong);
    let Ok(n) = jsize::try_from(signed::SIGNED_FIELDS) else {
        return LEN_ERR;
    };
    set(env, out, 0, n, vals.as_ptr());
    if check(env) != 0 {
        return LEN_ERR;
    }
    0
}

/// Outer record (A26). `out` = [kind, ct_off, ct_len].
#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_parser_NativeParser_parseRecord(
    env: *mut JNIEnv,
    _class: jclass,
    bytes: jbyteArray,
    out: jlongArray,
) -> jint {
    let Some(b) = read(env, bytes) else {
        return LEN_ERR;
    };
    let r = match record::parse(&b.0) {
        Ok(r) => r,
        Err(e) => return e.jni_code(),
    };
    let fns = &**env;
    let (Some(get_len), Some(set), Some(check)) = (
        fns.GetArrayLength,
        fns.SetLongArrayRegion,
        fns.ExceptionCheck,
    ) else {
        return LEN_ERR;
    };
    if out.is_null() || usize::try_from(get_len(env, out)).ok() != Some(record::RECORD_FIELDS) {
        return LEN_ERR;
    }
    let vals: [jlong; record::RECORD_FIELDS] = r.to_array().map(|x| x as jlong);
    let Ok(n) = jsize::try_from(record::RECORD_FIELDS) else {
        return LEN_ERR;
    };
    set(env, out, 0, n, vals.as_ptr());
    if check(env) != 0 {
        return LEN_ERR;
    }
    0
}

/// Attestation chain (A34/G4). `input` = count ‖ (u16 BE length ‖ DER)*,
/// `out` = [attest::ATTEST_FIELDS] fields (offsets in the input; the main process checks them again).
#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_parser_NativeParser_parseAttestation(
    env: *mut JNIEnv,
    _class: jclass,
    input: jbyteArray,
    out: jlongArray,
) -> jint {
    let Some(b) = read(env, input) else {
        return LEN_ERR;
    };
    let c = match attest::parse(&b.0) {
        Ok(c) => c,
        Err(e) => return e.jni_code(),
    };
    let fns = &**env;
    let (Some(get_len), Some(set), Some(check)) = (
        fns.GetArrayLength,
        fns.SetLongArrayRegion,
        fns.ExceptionCheck,
    ) else {
        return LEN_ERR;
    };
    if out.is_null() || usize::try_from(get_len(env, out)).ok() != Some(attest::ATTEST_FIELDS) {
        return LEN_ERR;
    }
    let vals: [jlong; attest::ATTEST_FIELDS] = c.to_array().map(|x| x as jlong);
    let Ok(n) = jsize::try_from(attest::ATTEST_FIELDS) else {
        return LEN_ERR;
    };
    set(env, out, 0, n, vals.as_ptr());
    if check(env) != 0 {
        return LEN_ERR;
    }
    0
}
