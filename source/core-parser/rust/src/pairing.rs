//! Pairing messages M1–M3 (review 02 section 5, review 04 section 3.1).
//!
//! ```text
//! body = version(1) ‖ role(1) ‖ nonce(32) ‖ ed25519(32) ‖ mldsa87(2592) ‖ signal_id(33)
//!        ‖ kdev_len(2, BE) ‖ kdev(1..=200) ‖ chain_len(4, BE) ‖ chain(0..=16384)
//!        ‖ prekey_bundle(A: 1775, B: 0) ‖ conn_seed(32)
//! auth = ed25519_sig(64) ‖ mldsa87_sig(4627) ‖ hmac(32)
//! M1 = body_B, M2 = body_A ‖ auth_A, M3 = auth_B ‖ pair_init(1..=4096)
//! ```
//!
//! The prekey bundle size follows from the role, not from a length field: always exactly 1 775 bytes for A,
//! no bundle for B. The end of M3 is libsignal's PreKeySignalMessage, whose content is checked by
//! libsignal in the main process (A22/P1); only the bounds here.
//!
//! SECURITY-REVIEW: every length is checked before reading; sums use `checked_add`;
//! the message must end exactly at the last field (no extra bytes).

use crate::Error;

pub const VERSION: u8 = 2;
pub const ROLE_A: u8 = b'A';
pub const ROLE_B: u8 = b'B';
pub const NONCE: usize = 32;
pub const ED25519_PUBLIC: usize = 32;
pub const MLDSA87_PUBLIC: usize = 2592;
pub const SIGNAL_IDENTITY: usize = 33;
pub const KDEV_MAX: usize = 200;
pub const CHAIN_MAX: usize = 16 * 1024;
pub const PREKEY_BUNDLE: usize = 1775;
pub const CONN_SEED: usize = 32;
pub const ED25519_SIG: usize = 64;
pub const MLDSA87_SIG: usize = 4627;
pub const MAC: usize = 32;
pub const AUTH: usize = ED25519_SIG + MLDSA87_SIG + MAC;
/// Upper bound of the PAIR_INIT message (PreKeySignalMessage, 1 KiB frame + Kyber ciphertext).
pub const PAIR_INIT_MAX: usize = 4096;

/// Fixed offsets from the start of the body.
pub const OFF_NONCE: usize = 2;
pub const OFF_ED25519: usize = OFF_NONCE + NONCE;
pub const OFF_MLDSA: usize = OFF_ED25519 + ED25519_PUBLIC;
pub const OFF_SIGNAL_ID: usize = OFF_MLDSA + MLDSA87_PUBLIC;
pub const OFF_KDEV_LEN: usize = OFF_SIGNAL_ID + SIGNAL_IDENTITY;

/// Message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    M1 = 1,
    M2 = 2,
    M3 = 3,
}

impl Kind {
    pub fn from_code(c: i32) -> Result<Kind, Error> {
        match c {
            1 => Ok(Kind::M1),
            2 => Ok(Kind::M2),
            3 => Ok(Kind::M3),
            _ => Err(Error::Kind),
        }
    }
}

/// Field offsets in the message. Fixed fields are computed from constants; only the variable ones here.
/// In M3 body_len = 0, auth starts at 0 and PAIR_INIT is `tail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layout {
    pub body_len: usize,
    pub kdev_off: usize,
    pub kdev_len: usize,
    pub chain_off: usize,
    pub chain_len: usize,
    pub bundle_off: usize,
    pub bundle_len: usize,
    pub seed_off: usize,
    pub auth_off: usize,
    pub tail_off: usize,
    pub tail_len: usize,
}

/// Length of the output array (`Layout::to_array`).
pub const LAYOUT_FIELDS: usize = 11;

impl Layout {
    /// For JNI: integers in the same order as the fields.
    pub fn to_array(self) -> [usize; LAYOUT_FIELDS] {
        [
            self.body_len,
            self.kdev_off,
            self.kdev_len,
            self.chain_off,
            self.chain_len,
            self.bundle_off,
            self.bundle_len,
            self.seed_off,
            self.auth_off,
            self.tail_off,
            self.tail_len,
        ]
    }
}

fn take(msg: &[u8], at: usize, n: usize) -> Result<&[u8], Error> {
    let end = at.checked_add(n).ok_or(Error::Length)?;
    msg.get(at..end).ok_or(Error::Length)
}

fn parse_body(msg: &[u8], role: u8) -> Result<Layout, Error> {
    let head = take(msg, 0, 2)?;
    match head {
        [v, r] => {
            if *v != VERSION {
                return Err(Error::Version);
            }
            if *r != role {
                return Err(Error::Role);
            }
        }
        _ => return Err(Error::Length),
    }
    let kl = take(msg, OFF_KDEV_LEN, 2)?;
    let kdev_len = match kl {
        [a, b] => usize::from(u16::from_be_bytes([*a, *b])),
        _ => return Err(Error::Length),
    };
    if kdev_len == 0 || kdev_len > KDEV_MAX {
        return Err(Error::Length);
    }
    let kdev_off = OFF_KDEV_LEN.checked_add(2).ok_or(Error::Length)?;
    take(msg, kdev_off, kdev_len)?;
    let chain_len_off = kdev_off.checked_add(kdev_len).ok_or(Error::Length)?;
    let cl = take(msg, chain_len_off, 4)?;
    let chain_len = match cl {
        [a, b, c, d] => {
            usize::try_from(u32::from_be_bytes([*a, *b, *c, *d])).map_err(|_| Error::Length)?
        }
        _ => return Err(Error::Length),
    };
    if chain_len > CHAIN_MAX {
        return Err(Error::Length);
    }
    let chain_off = chain_len_off.checked_add(4).ok_or(Error::Length)?;
    take(msg, chain_off, chain_len)?;
    let bundle_off = chain_off.checked_add(chain_len).ok_or(Error::Length)?;
    let bundle_len = if role == ROLE_A { PREKEY_BUNDLE } else { 0 };
    take(msg, bundle_off, bundle_len)?;
    let seed_off = bundle_off.checked_add(bundle_len).ok_or(Error::Length)?;
    take(msg, seed_off, CONN_SEED)?;
    let body_len = seed_off.checked_add(CONN_SEED).ok_or(Error::Length)?;
    Ok(Layout {
        body_len,
        kdev_off,
        kdev_len,
        chain_off,
        chain_len,
        bundle_off,
        bundle_len,
        seed_off,
        ..Layout::default()
    })
}

/// Checks the message structure. No extra bytes.
pub fn parse(msg: &[u8], kind: Kind) -> Result<Layout, Error> {
    match kind {
        Kind::M1 => {
            let l = parse_body(msg, ROLE_B)?;
            if msg.len() != l.body_len {
                return Err(Error::Length);
            }
            Ok(l)
        }
        Kind::M2 => {
            let mut l = parse_body(msg, ROLE_A)?;
            let total = l.body_len.checked_add(AUTH).ok_or(Error::Length)?;
            if msg.len() != total {
                return Err(Error::Length);
            }
            l.auth_off = l.body_len;
            Ok(l)
        }
        Kind::M3 => {
            let tail_len = msg.len().checked_sub(AUTH).ok_or(Error::Length)?;
            if tail_len == 0 || tail_len > PAIR_INIT_MAX {
                return Err(Error::Length);
            }
            Ok(Layout {
                tail_off: AUTH,
                tail_len,
                ..Layout::default()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(role: u8, kdev: usize, chain: usize) -> Vec<u8> {
        let mut v = vec![VERSION, role];
        v.extend(std::iter::repeat_n(
            1u8,
            NONCE + ED25519_PUBLIC + MLDSA87_PUBLIC,
        ));
        v.extend(std::iter::repeat_n(6u8, SIGNAL_IDENTITY));
        v.extend((kdev as u16).to_be_bytes());
        v.extend(std::iter::repeat_n(2u8, kdev));
        v.extend((chain as u32).to_be_bytes());
        v.extend(std::iter::repeat_n(3u8, chain));
        if role == ROLE_A {
            v.extend(std::iter::repeat_n(5u8, PREKEY_BUNDLE));
        }
        v.extend(std::iter::repeat_n(4u8, CONN_SEED));
        v
    }

    #[test]
    fn m1_layout() {
        let m = body(ROLE_B, 91, 1000);
        let l = parse(&m, Kind::M1).unwrap();
        assert_eq!(l.body_len, m.len());
        assert!(m[OFF_SIGNAL_ID..OFF_SIGNAL_ID + SIGNAL_IDENTITY]
            .iter()
            .all(|b| *b == 6));
        assert_eq!(l.kdev_off, OFF_KDEV_LEN + 2);
        assert_eq!(&m[l.kdev_off..l.kdev_off + l.kdev_len], &[2u8; 91][..]);
        assert_eq!(l.chain_len, 1000);
        assert!(m[l.chain_off..l.chain_off + 1000].iter().all(|b| *b == 3));
        assert_eq!(l.bundle_len, 0);
        assert_eq!(l.bundle_off, l.seed_off);
        assert!(m[l.seed_off..].iter().all(|b| *b == 4));
    }

    #[test]
    fn m2_layout_bundle_and_exact_length() {
        let mut m = body(ROLE_A, 91, 0);
        let bl = m.len();
        m.extend(std::iter::repeat_n(9u8, AUTH));
        let l = parse(&m, Kind::M2).unwrap();
        assert_eq!(l.auth_off, bl);
        assert_eq!(l.bundle_len, PREKEY_BUNDLE);
        assert!(m[l.bundle_off..l.bundle_off + PREKEY_BUNDLE]
            .iter()
            .all(|b| *b == 5));
        assert_eq!(l.seed_off, l.bundle_off + PREKEY_BUNDLE);
        m.push(0);
        assert_eq!(parse(&m, Kind::M2), Err(Error::Length));
        m.truncate(m.len() - 2);
        assert_eq!(parse(&m, Kind::M2), Err(Error::Length));
    }

    #[test]
    fn a_body_without_bundle_rejected() {
        // A's body without the bundle (in B's format): length does not match.
        let mut m = body(ROLE_B, 91, 0);
        m[1] = ROLE_A;
        m.extend(std::iter::repeat_n(9u8, AUTH));
        assert_eq!(parse(&m, Kind::M2), Err(Error::Length));
        // B's body with a bundle: extra bytes.
        let mut b = body(ROLE_A, 91, 0);
        b[1] = ROLE_B;
        assert_eq!(parse(&b, Kind::M1), Err(Error::Length));
    }

    #[test]
    fn m3_auth_and_pair_init() {
        let l = parse(&vec![0u8; AUTH + 2000], Kind::M3).unwrap();
        assert_eq!((l.auth_off, l.tail_off, l.tail_len), (0, AUTH, 2000));
        assert!(parse(&vec![0u8; AUTH + PAIR_INIT_MAX], Kind::M3).is_ok());
        assert_eq!(
            parse(&vec![0u8; AUTH + PAIR_INIT_MAX + 1], Kind::M3),
            Err(Error::Length)
        );
        assert_eq!(parse(&vec![0u8; AUTH], Kind::M3), Err(Error::Length)); // no PAIR_INIT
        assert_eq!(parse(&vec![0u8; AUTH - 1], Kind::M3), Err(Error::Length));
        assert_eq!(parse(&[], Kind::M3), Err(Error::Length));
    }

    #[test]
    fn rejects_wrong_version_role_and_kind() {
        let mut m = body(ROLE_B, 91, 0);
        assert_eq!(parse(&m, Kind::M2), Err(Error::Role)); // reflection: B's body in A's place
        m[0] = 1; // the old format is not accepted
        assert_eq!(parse(&m, Kind::M1), Err(Error::Version));
        m[0] = 3;
        assert_eq!(parse(&m, Kind::M1), Err(Error::Version));
        assert_eq!(Kind::from_code(4), Err(Error::Kind));
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(parse(&body(ROLE_B, 0, 0), Kind::M1), Err(Error::Length));
        assert_eq!(
            parse(&body(ROLE_B, KDEV_MAX + 1, 0), Kind::M1),
            Err(Error::Length)
        );
        assert_eq!(
            parse(&body(ROLE_B, 91, CHAIN_MAX + 1), Kind::M1),
            Err(Error::Length)
        );
        // The length field promises more than the message holds.
        let mut m = body(ROLE_B, 91, 10);
        let cl = OFF_KDEV_LEN + 2 + 91;
        m[cl..cl + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(parse(&m, Kind::M1), Err(Error::Length));
    }

    #[test]
    fn every_truncation_rejected_without_panic() {
        for (role, kind) in [(ROLE_B, Kind::M1), (ROLE_A, Kind::M2)] {
            let mut m = body(role, 91, 50);
            if kind == Kind::M2 {
                m.extend(std::iter::repeat_n(9u8, AUTH));
            }
            for n in 0..m.len() {
                assert!(parse(&m[..n], kind).is_err(), "pituus {n}");
            }
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // Light deterministic fuzzing (real fuzzing in T-28).
        let mut x: u32 = 0x1234_5678;
        for len in [0usize, 1, 2, 100, 2700, 2800, 4800, 8000, 9000, 12000] {
            for role in [ROLE_A, ROLE_B] {
                for _ in 0..100 {
                    let mut m = vec![0u8; len];
                    for b in m.iter_mut() {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        *b = x as u8;
                    }
                    if len > 1 {
                        m[0] = VERSION;
                        m[1] = role;
                    }
                    for k in [Kind::M1, Kind::M2, Kind::M3] {
                        let _ = parse(&m, k);
                    }
                }
            }
        }
    }
}
