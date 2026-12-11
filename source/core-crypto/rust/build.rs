// Builds the vendored libsodium 1.0.22 (third_party/libsodium). Provenance: the src/libsodium tree of
// https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz (SHA-256
// ADBDD8F16149E81AC6078A03ACA6FC03B592B89EF7B5ED83841C086191BE3349), minisign signature checked with key
// RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3. Unchanged except: include/sodium/version.h is copied
// from builds/msvc/version.h (as libsodium's own build.zig does), and the autotools Makefile.am/.in files are removed.
// The defines follow libsodium's build.zig; they only select platform features and never change algorithms.
//
// SECURITY-REVIEW: build defines (compare with libsodium's build.zig when updating). Paths are stripped from
// the binary (-ffile-prefix-map) so development machine directory names never reach the APK and the build
// is reproducible.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(e) => panic!("libsodium source directory missing: {}: {e}", dir.display()),
    };
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect(&p, ext, out);
        } else if p.extension().and_then(|x| x.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let src = manifest.join("third_party").join("libsodium").join("src");
    println!("cargo:rerun-if-changed=third_party/libsodium");
    println!("cargo:rerun-if-changed=build.rs");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("arch");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("os");
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let msvc = target_env == "msvc";

    let mut c_files = Vec::new();
    collect(&src, "c", &mut c_files);

    let mut b = cc::Build::new();
    b.include(src.join("include").join("sodium"));
    b.files(&c_files);
    b.warnings(false);

    if msvc {
        // Only for development machine tests (cargo test on Windows). Never in the APK.
        b.define("SODIUM_STATIC", "1");
        b.define("_CRT_SECURE_NO_WARNINGS", "1");
    } else {
        for flag in [
            "-fvisibility=hidden",
            "-fno-strict-aliasing",
            "-fno-strict-overflow",
            "-fwrapv",
            "-flax-vector-conversions",
            "-Werror=vla",
            "-fstack-protector-strong",
        ] {
            b.flag(flag);
        }
        b.flag(format!("-ffile-prefix-map={}=libsodium", src.display()));
        for (k, v) in [
            ("_GNU_SOURCE", "1"),
            ("CONFIGURED", "1"),
            ("DEV_MODE", "1"),
            ("HAVE_ATOMIC_OPS", "1"),
            ("HAVE_C11_MEMORY_FENCES", "1"),
            ("HAVE_GCC_MEMORY_FENCES", "1"),
            ("HAVE_INLINE_ASM", "1"),
            ("HAVE_INTTYPES_H", "1"),
            ("HAVE_STDINT_H", "1"),
            ("HAVE_TI_MODE", "1"),
            ("NATIVE_LITTLE_ENDIAN", "1"),
        ] {
            b.define(k, v);
        }
        if os == "android" || os == "linux" {
            b.define("ASM_HIDE_SYMBOL", ".hidden");
            b.define("TLS", "_Thread_local");
            for k in [
                "HAVE_CATCHABLE_ABRT",
                "HAVE_CATCHABLE_SEGV",
                "HAVE_CLOCK_GETTIME",
                "HAVE_GETPID",
                "HAVE_MADVISE",
                "HAVE_MLOCK",
                "HAVE_MMAP",
                "HAVE_MPROTECT",
                "HAVE_NANOSLEEP",
                "HAVE_POSIX_MEMALIGN",
                "HAVE_PTHREAD_PRIO_INHERIT",
                "HAVE_PTHREAD",
                "HAVE_RAISE",
                "HAVE_SYSCONF",
                "HAVE_SYS_AUXV_H",
                "HAVE_SYS_MMAN_H",
                "HAVE_SYS_PARAM_H",
                "HAVE_SYS_RANDOM_H",
                "HAVE_WEAK_SYMBOLS",
            ] {
                b.define(k, "1");
            }
        }
        match arch.as_str() {
            "x86_64" => {
                b.define("HAVE_CET_H", "1");
                for k in [
                    "HAVE_AMD64_ASM",
                    "HAVE_AVX_ASM",
                    "HAVE_CPUID",
                    "HAVE_MMINTRIN_H",
                    "HAVE_EMMINTRIN_H",
                    "HAVE_PMMINTRIN_H",
                    "HAVE_TMMINTRIN_H",
                    "HAVE_SMMINTRIN_H",
                    "HAVE_AVXINTRIN_H",
                    "HAVE_AVX2INTRIN_H",
                    "HAVE_AVX512FINTRIN_H",
                    "HAVE_WMMINTRIN_H",
                    "HAVE_RDRAND",
                ] {
                    b.define(k, "1");
                }
                let mut s_files = Vec::new();
                collect(&src, "S", &mut s_files);
                b.files(&s_files);
            }
            "aarch64" => {
                b.define("HAVE_ARMCRYPTO", "1");
            }
            other => panic!("tukematon arkkitehtuuri: {other}"),
        }
    }

    b.compile("sodium");
}
