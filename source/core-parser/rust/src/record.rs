//! Outer record in the Tor stream (A26, review 06 section 6).
//!
//! ```text
//! record = version(1) = 1 ‖ kind(1) ‖ len(2, BE) ‖ ciphertext(len) ‖ zeros
//! size   = always 1 156 bytes
//! kind   = 0x01 SIGNAL (len 1..=1 152), 0x02 DUMMY (len 0),
//!          0x03 NOTIFY (len exactly 1 064 = nonce 24 ‖ frame 1 024 ‖ tag 16; A37/J2)
//! ```
//!
//! SECURITY-REVIEW: size first, then version, kind, length and padding; no data out, only the offset.

use crate::Error;

pub const RECORD_SIZE: usize = 1156;
pub const RECORD_HEADER: usize = 4;
/// 1 024 inner frame + 128 upper bound of libsignal overhead.
pub const CIPHERTEXT_MAX: usize = RECORD_SIZE - RECORD_HEADER;
pub const VERSION: u8 = 1;
pub const SIGNAL: u8 = 0x01;
pub const DUMMY: u8 = 0x02;
/// A37/J2: wipe notification, XChaCha20-Poly1305(K_notify) over the inner frame.
pub const NOTIFY: u8 = 0x03;
pub const NOTIFY_LEN: usize = 24 + 1024 + 16;
/// Output array for JNI: [kind, ct_off, ct_len].
pub const RECORD_FIELDS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub kind: u8,
    pub ct_off: usize,
    pub ct_len: usize,
}

impl Record {
    pub fn to_array(self) -> [u64; RECORD_FIELDS] {
        [u64::from(self.kind), self.ct_off as u64, self.ct_len as u64]
    }
}

pub fn parse(bytes: &[u8]) -> Result<Record, Error> {
    if bytes.len() != RECORD_SIZE {
        return Err(Error::Length);
    }
    let (version, kind, len) = match bytes.get(..RECORD_HEADER) {
        Some([v, k, l0, l1]) => (*v, *k, usize::from(u16::from_be_bytes([*l0, *l1]))),
        _ => return Err(Error::Length),
    };
    if version != VERSION {
        return Err(Error::Version);
    }
    let len_ok = match kind {
        SIGNAL => (1..=CIPHERTEXT_MAX).contains(&len),
        DUMMY => len == 0,
        NOTIFY => len == NOTIFY_LEN,
        _ => return Err(Error::Type),
    };
    if !len_ok {
        return Err(Error::Length);
    }
    let end = RECORD_HEADER.checked_add(len).ok_or(Error::Length)?;
    let padding = bytes.get(end..).ok_or(Error::Length)?;
    if padding.iter().fold(0u8, |acc, b| acc | *b) != 0 {
        return Err(Error::Padding);
    }
    Ok(Record {
        kind,
        ct_off: RECORD_HEADER,
        ct_len: len,
    })
}

/// For the sender and tests: a SIGNAL record from ciphertext, or DUMMY (empty).
pub fn build(kind: u8, ciphertext: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(ciphertext.len()).ok()?;
    let ok = match kind {
        SIGNAL => (1..=CIPHERTEXT_MAX).contains(&ciphertext.len()),
        DUMMY => ciphertext.is_empty(),
        NOTIFY => ciphertext.len() == NOTIFY_LEN,
        _ => false,
    };
    if !ok {
        return None;
    }
    let mut v = Vec::with_capacity(RECORD_SIZE);
    v.push(VERSION);
    v.push(kind);
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(ciphertext);
    v.resize(RECORD_SIZE, 0);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_follow_spec() {
        assert_eq!(RECORD_SIZE, crate::frame::CLASS_1K + 128 + RECORD_HEADER);
        assert_eq!(CIPHERTEXT_MAX, 1152);
    }

    #[test]
    fn valid_records() {
        let d = build(DUMMY, &[]).unwrap();
        assert_eq!(d, {
            let mut z = vec![1, 2, 0, 0];
            z.resize(RECORD_SIZE, 0);
            z
        });
        assert_eq!(
            parse(&d),
            Ok(Record {
                kind: DUMMY,
                ct_off: 4,
                ct_len: 0
            })
        );
        for n in [1usize, 1097, 1132, CIPHERTEXT_MAX] {
            let ct: Vec<u8> = (0..n).map(|i| (i % 255) as u8 + 1).collect();
            let r = build(SIGNAL, &ct).unwrap();
            assert_eq!(
                parse(&r),
                Ok(Record {
                    kind: SIGNAL,
                    ct_off: 4,
                    ct_len: n
                })
            );
        }
    }

    #[test]
    fn invalid_records() {
        let good = build(SIGNAL, &[7u8; 1100]).unwrap();
        for n in [0usize, 1, 1155, 1157, 1024, 2048] {
            assert_eq!(parse(&vec![0u8; n]), Err(Error::Length), "{n}");
        }
        let mut v = good.clone();
        v[0] = 2;
        assert_eq!(parse(&v), Err(Error::Version));
        for k in [0u8, 4, 0xFF] {
            let mut t = good.clone();
            t[1] = k;
            assert_eq!(parse(&t), Err(Error::Type), "{k}");
        }
        // SIGNAL len 0 or over the limit; DUMMY len ≠ 0.
        let mut z = good.clone();
        z[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse(&z), Err(Error::Length));
        let mut big = good.clone();
        big[2..4].copy_from_slice(&1153u16.to_be_bytes());
        assert_eq!(parse(&big), Err(Error::Length));
        let mut d = build(DUMMY, &[]).unwrap();
        d[3] = 1;
        assert_eq!(parse(&d), Err(Error::Length));
        // Padding ≠ 0, also in DUMMY.
        let mut p = good.clone();
        p[RECORD_SIZE - 1] = 1;
        assert_eq!(parse(&p), Err(Error::Padding));
        let mut dp = build(DUMMY, &[]).unwrap();
        dp[100] = 0x80;
        assert_eq!(parse(&dp), Err(Error::Padding));
        assert!(build(SIGNAL, &[]).is_none());
        assert!(build(DUMMY, &[1]).is_none());
        assert!(build(SIGNAL, &[1u8; 1153]).is_none());
    }

    #[test]
    fn notify_record_exact_length() {
        // A37/J2: NOTIFY is exactly 1 064 bytes of ciphertext; any other length is rejected.
        let ct = vec![0xA5u8; NOTIFY_LEN];
        let r = build(NOTIFY, &ct).unwrap();
        assert_eq!(r.len(), RECORD_SIZE);
        assert_eq!(
            parse(&r),
            Ok(Record {
                kind: NOTIFY,
                ct_off: RECORD_HEADER,
                ct_len: NOTIFY_LEN
            })
        );
        for bad in [0usize, 1, NOTIFY_LEN - 1, NOTIFY_LEN + 1, CIPHERTEXT_MAX] {
            assert!(build(NOTIFY, &vec![1u8; bad]).is_none(), "{bad}");
            let mut t = r.clone();
            t[2..4].copy_from_slice(&(bad as u16).to_be_bytes());
            if bad > NOTIFY_LEN {
                for b in t
                    .iter_mut()
                    .skip(RECORD_HEADER + NOTIFY_LEN)
                    .take(bad - NOTIFY_LEN)
                {
                    *b = 1;
                }
            }
            assert_eq!(parse(&t), Err(Error::Length), "{bad}");
        }
        // Padding is zeros in NOTIFY too.
        let mut p = r.clone();
        p[RECORD_SIZE - 1] = 1;
        assert_eq!(parse(&p), Err(Error::Padding));
    }

    #[test]
    fn every_truncation_rejected_and_arbitrary_bytes_never_panic() {
        let r = build(SIGNAL, &[9u8; 1120]).unwrap();
        for n in 0..r.len() {
            assert!(parse(&r[..n]).is_err());
        }
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..3000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut m = r.clone();
            let at = (x % RECORD_SIZE as u64) as usize;
            m[at] ^= 1 << (x >> 61);
            if let Ok(p) = parse(&m) {
                assert_eq!(p.kind, SIGNAL);
                if p.ct_len == 1120 {
                    // The change hit the ciphertext: structure unchanged (libsignal authenticates the content).
                    assert!((RECORD_HEADER..RECORD_HEADER + 1120).contains(&at));
                } else {
                    // A change to the length field can reach into the zero padding: the ciphertext grows with zeros,
                    // and libsignal's MAC rejects it. Shortening does not pass (padding ≠ 0).
                    assert!((2..4).contains(&at) && p.ct_len > 1120);
                }
            }
        }
    }
}
