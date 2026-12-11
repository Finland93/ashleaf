//! Thin layer over Tor's own C interface (`tor_api.h`), A27/C1.
//!
//! tor-android's `TorService` is not used: it would send its state as a system-wide
//! broadcast and open TCP ports. This layer loads `libtor.so` and calls directly:
//! `tor_main_configuration_new`, `..._set_command_line`, `..._setup_control_socket`,
//! `tor_run_main`, `tor_main_configuration_free`.
//!
//! SECURITY-REVIEW: Tor does not copy argv (`tor_api.c` stores the pointer), so the arguments
//! are owned by [`Instance`] for the whole run. The arguments hold no secrets: keys are given
//! only through the control connection (A26/P4).
#![deny(unsafe_op_in_unsafe_fn)]

mod jni;

use std::ffi::{c_char, c_int, c_void, CString};
use std::sync::atomic::{AtomicU8, Ordering};

/// Maximum number and length of arguments. Bridge lines are the longest (~400 bytes).
pub const MAX_ARGS: usize = 96;
pub const MAX_ARG_LEN: usize = 1024;

/// NUL-terminated argv whose memory stays in place (CString data is on the heap).
pub struct Argv {
    owned: Vec<CString>,
    ptrs: Vec<*mut c_char>,
}

impl Argv {
    pub fn argc(&self) -> c_int {
        // build_argv limits the count to MAX_ARGS, so the conversion always succeeds.
        c_int::try_from(self.owned.len()).unwrap_or(0)
    }

    pub fn as_mut_ptr(&mut self) -> *mut *mut c_char {
        self.ptrs.as_mut_ptr()
    }

    pub fn args(&self) -> impl Iterator<Item = &[u8]> {
        self.owned.iter().map(|c| c.as_bytes())
    }
}

/// Checks and assembles argv. Rejects an empty list, too many or too long arguments,
/// an empty argument and a NUL byte (it would silently cut the argument).
pub fn build_argv(args: &[Vec<u8>]) -> Option<Argv> {
    if args.is_empty() || args.len() > MAX_ARGS {
        return None;
    }
    let mut owned = Vec::with_capacity(args.len());
    for a in args {
        if a.is_empty() || a.len() > MAX_ARG_LEN {
            return None;
        }
        owned.push(CString::new(a.clone()).ok()?);
    }
    let mut ptrs: Vec<*mut c_char> = owned.iter().map(|c| c.as_ptr().cast_mut()).collect();
    ptrs.push(std::ptr::null_mut());
    Some(Argv { owned, ptrs })
}

type FnNew = unsafe extern "C" fn() -> *mut c_void;
type FnSetCmd = unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char) -> c_int;
type FnCtrl = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnFree = unsafe extern "C" fn(*mut c_void);
type FnRun = unsafe extern "C" fn(*const c_void) -> c_int;

/// `tor_api` functions from `libtor.so`.
pub struct TorApi {
    new: FnNew,
    set_cmd: FnSetCmd,
    ctrl: FnCtrl,
    free: FnFree,
    run: FnRun,
}

#[cfg(target_os = "android")]
mod dl {
    use std::ffi::{c_char, c_int, c_void};
    #[link(name = "dl")]
    extern "C" {
        pub fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }
    /// bionic, 64-bit: RTLD_NOW = 2.
    pub const RTLD_NOW: c_int = 2;
}

impl TorApi {
    /// Loads `libtor.so`. Kotlin has already loaded it (`System.loadLibrary("tor")`), so this
    /// returns the same handle. Any missing symbol = None.
    #[cfg(target_os = "android")]
    pub fn load() -> Option<TorApi> {
        // SAFETY: the constant strings are NUL-terminated; dlsym returns either null or a function
        // address whose type matches tor_api.h (tor 0.4.9).
        unsafe {
            let h = dl::dlopen(c"libtor.so".as_ptr(), dl::RTLD_NOW);
            if h.is_null() {
                return None;
            }
            let sym = |name: &std::ffi::CStr| -> Option<*mut c_void> {
                let p = dl::dlsym(h, name.as_ptr());
                (!p.is_null()).then_some(p)
            };
            Some(TorApi {
                new: std::mem::transmute::<*mut c_void, FnNew>(sym(c"tor_main_configuration_new")?),
                set_cmd: std::mem::transmute::<*mut c_void, FnSetCmd>(sym(c"tor_main_configuration_set_command_line")?),
                ctrl: std::mem::transmute::<*mut c_void, FnCtrl>(sym(c"tor_main_configuration_setup_control_socket")?),
                free: std::mem::transmute::<*mut c_void, FnFree>(sym(c"tor_main_configuration_free")?),
                run: std::mem::transmute::<*mut c_void, FnRun>(sym(c"tor_run_main")?),
            })
        }
    }

    /// The development machine has no libtor.so.
    #[cfg(not(target_os = "android"))]
    pub fn load() -> Option<TorApi> {
        None
    }
}

/// One Tor run. Tor can run only once per process: a restart = a new `:tor` process.
/// Instance is static (no Drop), and Kotlin handles no pointers.
///
/// States: CREATED → CONTROL (control connection taken) → RUNNING. The order is enforced: Tor's
/// `setup_control_socket` must be called before `tor_run_main`, and each only once.
pub struct Instance {
    api: TorApi,
    cfg: *mut c_void,
    // Tor reads argv for the whole run.
    _argv: Argv,
    state: AtomicU8,
}

// SAFETY: cfg is used from two threads only in the state machine order (atomic transition);
// it is freed only at the end of run(), after which the DONE state blocks every call.
unsafe impl Send for Instance {}
unsafe impl Sync for Instance {}

const CREATED: u8 = 0;
const CONTROL: u8 = 1;
const RUNNING: u8 = 2;
const DONE: u8 = 3;

/// Invalid Tor control connection handle (`INVALID_TOR_CONTROL_SOCKET`).
pub const INVALID_SOCKET: c_int = -1;
/// `run`: wrong state (control connection not taken, or the run already in progress).
pub const RUN_STATE_ERR: c_int = -100;

impl Instance {
    pub fn new(api: TorApi, mut argv: Argv) -> Option<Instance> {
        // SAFETY: api is loaded from libtor.so; cfg is checked; argv lives with the Instance.
        unsafe {
            let cfg = (api.new)();
            if cfg.is_null() {
                return None;
            }
            if (api.set_cmd)(cfg, argv.argc(), argv.as_mut_ptr()) != 0 {
                (api.free)(cfg);
                return None;
            }
            Some(Instance { api, cfg, _argv: argv, state: AtomicU8::new(CREATED) })
        }
    }

    /// Owning control connection (socketpair). Only once and before `run`.
    /// SECURITY-REVIEW: Tor shuts down when this connection is closed (owning controller).
    pub fn control_socket(&self) -> c_int {
        if self.state.compare_exchange(CREATED, CONTROL, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return INVALID_SOCKET;
        }
        // SAFETY: cfg is alive; the state guarantees run is not in progress.
        unsafe { (self.api.ctrl)(self.cfg) }
    }

    /// Runs Tor until it shuts down. Blocks the calling thread. Only once, after the control connection.
    /// After it returns the configuration is freed: that closes Tor's end of the control connection, so
    /// the Kotlin reader gets EOF and does not keep waiting even if Tor stops at once (invalid configuration).
    pub fn run(&self) -> c_int {
        if self.state.compare_exchange(CONTROL, RUNNING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return RUN_STATE_ERR;
        }
        // SAFETY: cfg and argv are alive; the RUNNING state blocks other calls, and DONE blocks reuse.
        unsafe {
            let rc = (self.api.run)(self.cfg);
            self.state.store(DONE, Ordering::SeqCst);
            (self.api.free)(self.cfg);
            rc
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<Vec<u8>> {
        args.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn argv_is_null_terminated_and_preserves_order() {
        let mut a = build_argv(&v(&["tor", "--quiet", "--DisableNetwork", "1"])).unwrap();
        assert_eq!(a.argc(), 4);
        let collected: Vec<&[u8]> = a.args().collect();
        assert_eq!(collected, vec![b"tor".as_slice(), b"--quiet", b"--DisableNetwork", b"1"]);
        let p = a.as_mut_ptr();
        // SAFETY: argv holds argc + 1 pointers.
        unsafe {
            assert!((*p.add(4)).is_null());
            assert_eq!(std::ffi::CStr::from_ptr(*p.add(2)).to_bytes(), b"--DisableNetwork");
        }
    }

    #[test]
    fn rejects_empty_list_and_empty_argument() {
        assert!(build_argv(&[]).is_none());
        assert!(build_argv(&v(&["tor", ""])).is_none());
    }

    #[test]
    fn rejects_embedded_nul() {
        // NUL would silently cut the argument: "--SocksPort unix:/x\0 9050" -> "unix:/x".
        assert!(build_argv(&[b"tor".to_vec(), b"unix:/a\0b".to_vec()]).is_none());
    }

    #[test]
    fn rejects_too_many_or_too_long() {
        let many: Vec<Vec<u8>> = (0..=MAX_ARGS).map(|_| b"x".to_vec()).collect();
        assert!(build_argv(&many).is_none());
        assert!(build_argv(&many[..MAX_ARGS]).is_some());
        assert!(build_argv(&[b"tor".to_vec(), vec![b'a'; MAX_ARG_LEN + 1]]).is_none());
        assert!(build_argv(&[b"tor".to_vec(), vec![b'a'; MAX_ARG_LEN]]).is_some());
    }

    #[test]
    fn no_libtor_on_host() {
        assert!(TorApi::load().is_none());
    }
}
