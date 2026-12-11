//! JNI interface for the Kotlin class `app.ashleaf.tor.NativeTor` (A27/C1).
//!
//! One Tor run per process: `create` → `controlSocket` → `run`. Kotlin handles no
//! pointers; the run lives in a static slot that is never freed.
//!
//! SECURITY-REVIEW: argument array lengths are checked; no panics (errors as codes);
//! `create` only once.
#![allow(unsafe_code)]

use crate::{build_argv, Instance, TorApi, INVALID_SOCKET, MAX_ARGS, MAX_ARG_LEN, RUN_STATE_ERR};
use jni_sys::{jbyte, jbyteArray, jclass, jint, jobjectArray, JNIEnv};
use std::sync::OnceLock;

/// `create`: 0 = ok. Negative codes are constants in Kotlin `NativeTor`.
pub const OK: jint = 0;
pub const ERR_ARGS: jint = -1;
pub const ERR_LOAD: jint = -2;
pub const ERR_CONFIG: jint = -3;
pub const ERR_ALREADY: jint = -4;
pub const ERR_NOT_CREATED: jint = -5;

static TOR: OnceLock<Instance> = OnceLock::new();

/// SAFETY: `env` is a valid pointer given by the JVM for the duration of this call.
unsafe fn read_args(env: *mut JNIEnv, arr: jobjectArray) -> Option<Vec<Vec<u8>>> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    // SAFETY: env is valid (the caller's promise).
    let fns = unsafe { &**env };
    let (get_len, get_elem, get_region, del, check) = (
        fns.GetArrayLength?,
        fns.GetObjectArrayElement?,
        fns.GetByteArrayRegion?,
        fns.DeleteLocalRef?,
        fns.ExceptionCheck?,
    );
    // SAFETY: arr is Kotlin's Array<ByteArray>; every JNI call is checked.
    unsafe {
        let n = usize::try_from(get_len(env, arr)).ok()?;
        if n == 0 || n > MAX_ARGS {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let e = get_elem(env, arr, i32::try_from(i).ok()?) as jbyteArray;
            if check(env) != 0 || e.is_null() {
                return None;
            }
            let len = get_len(env, e);
            let m = usize::try_from(len).ok().filter(|m| (1..=MAX_ARG_LEN).contains(m));
            let Some(m) = m else {
                del(env, e);
                return None;
            };
            let mut buf = vec![0u8; m];
            get_region(env, e, 0, len, buf.as_mut_ptr().cast::<jbyte>());
            del(env, e);
            if check(env) != 0 {
                return None;
            }
            out.push(buf);
        }
        Some(out)
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_tor_NativeTor_create(
    env: *mut JNIEnv,
    _class: jclass,
    args: jobjectArray,
) -> jint {
    if TOR.get().is_some() {
        return ERR_ALREADY;
    }
    // SAFETY: env and args from the JVM.
    let Some(raw) = (unsafe { read_args(env, args) }) else {
        return ERR_ARGS;
    };
    let Some(argv) = build_argv(&raw) else {
        return ERR_ARGS;
    };
    let Some(api) = TorApi::load() else {
        return ERR_LOAD;
    };
    let Some(inst) = Instance::new(api, argv) else {
        return ERR_CONFIG;
    };
    match TOR.set(inst) {
        Ok(()) => OK,
        // A competing create got there first; this extra cfg is left unfreed (error path only).
        Err(_) => ERR_ALREADY,
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_tor_NativeTor_controlSocket(_env: *mut JNIEnv, _class: jclass) -> jint {
    match TOR.get() {
        Some(t) => t.control_socket(),
        None => INVALID_SOCKET,
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_app_ashleaf_tor_NativeTor_run(_env: *mut JNIEnv, _class: jclass) -> jint {
    match TOR.get() {
        Some(t) => t.run(),
        None => ERR_NOT_CREATED,
    }
}

const _: () = assert!(RUN_STATE_ERR != ERR_NOT_CREATED);
