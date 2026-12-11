//! Inner message frame. Parsed after libsignal decryption, always
//! in the isolated process.
//!
//! ```text
//! frame = version(1) ‖ type(1) ‖ counter(8, BE) ‖ body_len(2, BE) ‖ body ‖ padding(zeros)
//! size  = 1 024 bytes, always (A23/P2: one size class for all traffic)
//! ```
//!
//! Checks in this order: size → version → type (only directly allowed) →
//! counter ≠ 0 → body_len fits → padding is zeros → type-specific body.
//! Comparing the counter with the previous one (replay) is the caller's job, because it needs state.
//!
//! The signed types 0x04–0x08 travel only as SIGNED_PART chunks (review 05, 5.3);
//! their assembly and inner format are checked in signed.rs, not here.
//!
//! SECURITY-REVIEW: every length is checked before reading; no indexing without `get`;
//! unknown type, reserved type (0x09, 0x10–0x1F), media and direct 0x04–0x08 are rejected.

use crate::Error;

pub const VERSION: u8 = crate::FRAME_VERSION;
pub const HEADER: usize = 12;
/// The only size class (A23/P2). A larger packet would reveal an event on the network (review 05, L1).
pub const CLASS_1K: usize = 1024;

pub const PAD_MESSAGE: u8 = 0x01;
pub const ACK: u8 = 0x02;
pub const COVER: u8 = 0x03;
/// 0x04–0x08: only assembled from SIGNED_PARTs (inner_type), never as a direct frame.
pub const DELETE_CONVERSATION: u8 = 0x04;
pub const STATUS: u8 = 0x05;
pub const REVOCATION: u8 = 0x06;
pub const PAD_COMPROMISED: u8 = 0x07;
pub const HANDSHAKE: u8 = 0x08;
pub const PAIR_INIT: u8 = 0x0A;
pub const PAIR_CONFIRM: u8 = 0x0B;
pub const SIGNED_PART: u8 = 0x0C;
/// A40: text message.
pub const TEXT_MESSAGE: u8 = 0x0D;
/// A40/V5: deleting one's own message; only assembled from SIGNED_PARTs (inner_type).
pub const DELETE_MESSAGE: u8 = 0x0E;

/// A40: size of the character set; a byte ≥ this is invalid.
pub const TEXT_GLYPHS: u8 = 87;
/// A40: character slots; body = retention code ‖ length (u16 BE, 1..=600) ‖ 600 characters.
pub const TEXT_MAX: usize = 600;
pub const TEXT_BODY: usize = 3 + TEXT_MAX;

/// Pad message body (A11): 23 groups × 5 digits, values 0–9.
pub const PAD_DIGITS: usize = 23 * 5;
/// A29/E4, A40: sender's retention code (0 = on reading, 1 = 5 min, 6 = 30 min, 2 = 1 h, 7 = 6 h,
/// 3 = 1 day, 4 = 7 days). 5 (30 days) removed (A40). Any other value is rejected.
pub const RETENTION_CODES: [u8; 7] = [0, 1, 2, 3, 4, 6, 7];
pub const PAD_BODY: usize = PAD_DIGITS + 1;
/// ACK body = acknowledged counter (A23/P1).
pub const ACK_BODY: usize = 8;
/// SIGNED_PART body = msg_id(8) ‖ index(1) ‖ count(1) ‖ data(1..=PART_DATA_MAX).
pub const PART_HEADER: usize = 10;
pub const PART_DATA_MAX: usize = CLASS_1K - HEADER - PART_HEADER;
pub const PART_COUNT_MIN: u8 = 2;
/// Frame-level upper bound: HANDSHAKE at most 16 chunks (A36/H1); other types [`PART_COUNT_MAX_SIGNED`].
pub const PART_COUNT_MAX: u8 = 16;
/// Upper bound for the other signed inner types (review 05, 5.3).
pub const PART_COUNT_MAX_SIGNED: u8 = 8;

/// Parsed frame: body is `bytes[body_off..body_off + body_len]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: u8,
    pub counter: u64,
    pub body_off: usize,
    pub body_len: usize,
}

/// Length of the output array for JNI (`Frame::to_array`).
pub const FRAME_FIELDS: usize = 4;

impl Frame {
    pub fn to_array(self) -> [u64; FRAME_FIELDS] {
        // usize → u64 never truncates on supported platforms (32/64-bit).
        [
            u64::from(self.frame_type),
            self.counter,
            self.body_off as u64,
            self.body_len as u64,
        ]
    }
}

/// Types allowed directly as a frame (A23/P2).
fn direct(frame_type: u8) -> bool {
    matches!(
        frame_type,
        PAD_MESSAGE | TEXT_MESSAGE | ACK | COVER | PAIR_INIT | PAIR_CONFIRM | SIGNED_PART
    )
}

/// Type-specific body.
fn check_body(frame_type: u8, body: &[u8]) -> Result<(), Error> {
    let ok = match frame_type {
        COVER | PAIR_INIT | PAIR_CONFIRM => body.is_empty(),
        PAD_MESSAGE => match body.split_last() {
            Some((code, digits)) => {
                digits.len() == PAD_DIGITS
                    && digits.iter().all(|d| *d <= 9)
                    && RETENTION_CODES.contains(code)
            }
            None => false,
        },
        // SECURITY-REVIEW: A40: fixed size, length 1..=600 and every byte (also padding) in the character set.
        TEXT_MESSAGE => match body {
            [code, hi, lo, glyphs @ ..] => {
                glyphs.len() == TEXT_MAX
                    && RETENTION_CODES.contains(code)
                    && (1..=TEXT_MAX).contains(&usize::from(u16::from_be_bytes([*hi, *lo])))
                    && glyphs.iter().all(|g| *g < TEXT_GLYPHS)
            }
            _ => false,
        },
        // The acknowledged counter ≠ 0, because counters start at one.
        ACK => body.len() == ACK_BODY && body.iter().any(|b| *b != 0),
        SIGNED_PART => match body {
            [_, _, _, _, _, _, _, _, index, count, data @ ..] => {
                (PART_COUNT_MIN..=PART_COUNT_MAX).contains(count)
                    && index < count
                    && (1..=PART_DATA_MAX).contains(&data.len())
            }
            _ => false,
        },
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Body)
    }
}

pub fn parse(bytes: &[u8]) -> Result<Frame, Error> {
    if bytes.len() != CLASS_1K {
        return Err(Error::Length);
    }
    let head = bytes.get(..HEADER).ok_or(Error::Length)?;
    let (version, frame_type, counter, body_len) = match head {
        [v, t, c0, c1, c2, c3, c4, c5, c6, c7, l0, l1] => (
            *v,
            *t,
            u64::from_be_bytes([*c0, *c1, *c2, *c3, *c4, *c5, *c6, *c7]),
            usize::from(u16::from_be_bytes([*l0, *l1])),
        ),
        _ => return Err(Error::Length),
    };
    if version != VERSION {
        return Err(Error::Version);
    }
    if !direct(frame_type) {
        return Err(Error::Type);
    }
    if counter == 0 {
        return Err(Error::Counter);
    }
    let body_end = HEADER.checked_add(body_len).ok_or(Error::Length)?;
    let body = bytes.get(HEADER..body_end).ok_or(Error::Length)?;
    let padding = bytes.get(body_end..).ok_or(Error::Length)?;
    if padding.iter().fold(0u8, |acc, b| acc | *b) != 0 {
        return Err(Error::Padding);
    }
    check_body(frame_type, body)?;
    Ok(Frame {
        frame_type,
        counter,
        body_off: HEADER,
        body_len,
    })
}

/// For tests and the sender: builds a 1 KiB frame (not used on receive).
pub fn build(frame_type: u8, counter: u64, body: &[u8]) -> Option<Vec<u8>> {
    let n = u16::try_from(body.len()).ok()?;
    if HEADER.checked_add(body.len())? > CLASS_1K {
        return None;
    }
    let mut v = Vec::with_capacity(CLASS_1K);
    v.push(VERSION);
    v.push(frame_type);
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(body);
    v.resize(CLASS_1K, 0);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift: property tests without a new dependency (rule 17).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// The only types allowed directly as a frame (A23/P2).
    const DIRECT: [u8; 7] = [
        TEXT_MESSAGE,
        PAD_MESSAGE,
        ACK,
        COVER,
        PAIR_INIT,
        PAIR_CONFIRM,
        SIGNED_PART,
    ];

    fn part(msg_id: u64, index: u8, count: u8, data: &[u8]) -> Vec<u8> {
        let mut b = msg_id.to_be_bytes().to_vec();
        b.push(index);
        b.push(count);
        b.extend_from_slice(data);
        b
    }

    /// Random valid frame: (type, counter, body).
    fn valid(r: &mut Rng) -> (u8, u64, Vec<u8>) {
        let t = DIRECT[r.below(DIRECT.len())];
        let counter = r.next().max(1);
        let body = match t {
            COVER | PAIR_INIT | PAIR_CONFIRM => vec![],
            PAD_MESSAGE => {
                let mut b: Vec<u8> = (0..PAD_DIGITS).map(|_| (r.below(10)) as u8).collect();
                b.push(RETENTION_CODES[r.below(RETENTION_CODES.len())]);
                b
            }
            ACK => r.next().max(1).to_be_bytes().to_vec(),
            TEXT_MESSAGE => {
                let mut b = vec![RETENTION_CODES[r.below(RETENTION_CODES.len())]];
                b.extend((1 + r.below(TEXT_MAX) as u16).to_be_bytes());
                b.extend((0..TEXT_MAX).map(|_| r.below(usize::from(TEXT_GLYPHS)) as u8));
                b
            }
            _ => {
                let count = PART_COUNT_MIN
                    + r.below(usize::from(PART_COUNT_MAX - PART_COUNT_MIN) + 1) as u8;
                let index = r.below(usize::from(count)) as u8;
                let n = 1 + r.below(PART_DATA_MAX);
                part(r.next(), index, count, &r.bytes(n))
            }
        };
        (t, counter, body)
    }

    #[test]
    fn pairing_frames_match_5d_constants() {
        // The same bytes as PairingFrames in core-identity.
        let init = build(PAIR_INIT, 1, &[]).unwrap();
        assert_eq!(&init[..12], &[1, 0x0A, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(
            parse(&init),
            Ok(Frame {
                frame_type: PAIR_INIT,
                counter: 1,
                body_off: 12,
                body_len: 0
            })
        );
    }

    #[test]
    fn part_limits_fill_exactly_one_class() {
        assert_eq!(HEADER + PART_HEADER + PART_DATA_MAX, CLASS_1K);
        // The largest assembled message fits both signatures and the handshake (review 05, 5.3).
        assert!(usize::from(PART_COUNT_MAX) * PART_DATA_MAX >= 3 + 64 + 4627 + 1024);
    }

    #[test]
    fn property_round_trip() {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..3000 {
            let (t, c, body) = valid(&mut r);
            let f = build(t, c, &body).unwrap();
            let p = parse(&f).unwrap();
            assert_eq!((p.frame_type, p.counter, p.body_len), (t, c, body.len()));
            assert_eq!(&f[p.body_off..p.body_off + p.body_len], &body[..]);
        }
    }

    #[test]
    fn property_wrong_length_rejected() {
        let mut r = Rng(7);
        for _ in 0..300 {
            let (t, c, body) = valid(&mut r);
            let f = build(t, c, &body).unwrap();
            let cut = r.below(f.len());
            assert_eq!(parse(&f[..cut]), Err(Error::Length));
            let mut longer = f.clone();
            let extra = 1 + r.below(100);
            longer.extend(r.bytes(extra));
            assert_eq!(parse(&longer), Err(Error::Length));
        }
    }

    #[test]
    fn every_truncation_rejected() {
        let f = build(SIGNED_PART, 5, &part(1, 0, 2, &[7u8; PART_DATA_MAX])).unwrap();
        for n in 0..f.len() {
            assert!(parse(&f[..n]).is_err(), "pituus {n}");
        }
    }

    #[test]
    fn property_single_byte_change_detected_or_consistent() {
        // Any one-byte change is either rejected or produces a frame whose fields
        // match the changed bytes (never a contradictory result and never a panic).
        let mut r = Rng(0xDEAD_BEEF);
        for _ in 0..2000 {
            let (t, c, body) = valid(&mut r);
            let mut f = build(t, c, &body).unwrap();
            let at = r.below(f.len());
            let bit = 1u8 << r.below(8);
            f[at] ^= bit;
            match parse(&f) {
                Err(_) => {}
                Ok(p) => {
                    assert_eq!(p.frame_type, f[1]);
                    assert_eq!(p.counter, u64::from_be_bytes(f[2..10].try_into().unwrap()));
                    assert_eq!(p.body_len, usize::from(u16::from_be_bytes([f[10], f[11]])));
                    // A change in the padding cannot pass.
                    assert!(at < HEADER + p.body_len);
                }
            }
        }
    }

    #[test]
    fn padding_must_be_zero() {
        let mut f = build(COVER, 1, &[]).unwrap();
        f[CLASS_1K - 1] = 1;
        assert_eq!(parse(&f), Err(Error::Padding));
        let mut g = build(ACK, 1, &5u64.to_be_bytes()).unwrap();
        g[HEADER + ACK_BODY] = 0x80;
        assert_eq!(parse(&g), Err(Error::Padding));
    }

    #[test]
    fn unknown_reserved_and_media_types_rejected() {
        for t in (0u8..=255).filter(|t| !DIRECT.contains(t)) {
            let f = build(t, 1, &[]).unwrap();
            assert_eq!(parse(&f), Err(Error::Type), "tyyppi {t:#x}");
        }
    }

    #[test]
    fn signed_types_only_reassembled() {
        // A23/P2: 0x04–0x08 travel only as SIGNED_PART chunks; a direct frame is rejected
        // regardless of a valid-looking body.
        for t in [
            DELETE_CONVERSATION,
            STATUS,
            REVOCATION,
            PAD_COMPROMISED,
            HANDSHAKE,
        ] {
            for body in [&[][..], &[1][..], &[1u8; 500][..]] {
                assert_eq!(
                    parse(&build(t, 1, body).unwrap()),
                    Err(Error::Type),
                    "tyyppi {t:#x}"
                );
            }
        }
    }

    #[test]
    fn version_and_counter() {
        let mut f = build(COVER, 1, &[]).unwrap();
        f[0] = 2;
        assert_eq!(parse(&f), Err(Error::Version));
        let z = build(COVER, 0, &[]).unwrap();
        assert_eq!(parse(&z), Err(Error::Counter));
        let max = build(COVER, u64::MAX, &[]).unwrap();
        assert_eq!(parse(&max).unwrap().counter, u64::MAX);
    }

    #[test]
    fn only_one_size_class() {
        // A23/P2: 4 and 16 KiB removed from all types, also the handshake (L1).
        for n in [0usize, 1, 1023, 1025, 2048, 4096, 16384, 20000] {
            let mut f = vec![0u8; n];
            if n > 12 {
                f[..12].copy_from_slice(&[1, PAIR_CONFIRM, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
            }
            assert_eq!(parse(&f), Err(Error::Length), "{n}");
        }
        let mut big = build(SIGNED_PART, 1, &part(1, 0, 2, &[1; 10])).unwrap();
        big.resize(4096, 0);
        assert_eq!(parse(&big), Err(Error::Length));
    }

    #[test]
    fn body_len_beyond_frame_rejected() {
        let mut f = build(COVER, 1, &[]).unwrap();
        f[10..12].copy_from_slice(&((CLASS_1K - HEADER + 1) as u16).to_be_bytes());
        assert_eq!(parse(&f), Err(Error::Length));
        f[10..12].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(parse(&f), Err(Error::Length));
        // An exactly full body is accepted.
        let full = build(SIGNED_PART, 1, &part(9, 1, 8, &[9; PART_DATA_MAX])).unwrap();
        assert_eq!(parse(&full).unwrap().body_len, CLASS_1K - HEADER);
        assert!(build(SIGNED_PART, 1, &part(9, 1, 8, &[9; PART_DATA_MAX + 1])).is_none());
    }

    #[test]
    fn ack_body_is_acknowledged_counter() {
        // A23/P1: ACK body = acknowledged counter (8 bytes), no signature.
        assert!(parse(&build(ACK, 3, &1u64.to_be_bytes()).unwrap()).is_ok());
        assert!(parse(&build(ACK, 3, &u64::MAX.to_be_bytes()).unwrap()).is_ok());
        assert_eq!(
            parse(&build(ACK, 3, &0u64.to_be_bytes()).unwrap()),
            Err(Error::Body)
        );
        for n in [0usize, 1, 7, 9, 64, CLASS_1K - HEADER] {
            let f = build(ACK, 3, &vec![1u8; n]).unwrap();
            assert_eq!(parse(&f), Err(Error::Body), "{n}");
        }
    }

    #[test]
    fn signed_part_header_limits() {
        assert!(parse(&build(SIGNED_PART, 1, &part(1, 0, 2, &[1])).unwrap()).is_ok());
        assert!(parse(&build(SIGNED_PART, 1, &part(u64::MAX, 7, 8, &[0])).unwrap()).is_ok());
        // A36/H1: 16 at frame level (HANDSHAKE); the inner type limit is checked on assembly (signed.rs).
        assert!(parse(&build(SIGNED_PART, 1, &part(1, 15, 16, &[0])).unwrap()).is_ok());
        let bad = [
            part(1, 0, 2, &[]),  // no data
            part(1, 0, 1, &[1]), // count < 2: a one-chunk message cannot fit (ML-DSA-87)
            part(1, 0, 0, &[1]),
            part(1, 0, 17, &[1]), // count > 16
            part(1, 0, 255, &[1]),
            part(1, 2, 2, &[1]), // index ≥ count
            part(1, 255, 8, &[1]),
            vec![0; PART_HEADER - 1],
            vec![],
        ];
        for b in bad {
            assert_eq!(
                parse(&build(SIGNED_PART, 1, &b).unwrap()),
                Err(Error::Body),
                "{:?}",
                &b[..b.len().min(10)]
            );
        }
    }

    #[test]
    fn type_specific_bodies() {
        assert_eq!(parse(&build(COVER, 1, &[0]).unwrap()), Err(Error::Body));
        assert_eq!(
            parse(&build(PAIR_CONFIRM, 1, &[1]).unwrap()),
            Err(Error::Body)
        );
        assert_eq!(parse(&build(PAIR_INIT, 1, &[0]).unwrap()), Err(Error::Body));
        // A29/E4: 115 digit values + retention code 0–5 (0 = on reading … 5 = 30 days).
        let mut pad = vec![9u8; PAD_BODY];
        pad[PAD_DIGITS] = 4;
        assert!(parse(&build(PAD_MESSAGE, 1, &pad).unwrap()).is_ok());
        pad[50] = 10; // not a digit value
        assert_eq!(
            parse(&build(PAD_MESSAGE, 1, &pad).unwrap()),
            Err(Error::Body)
        );
        pad[50] = 9;
        for code in RETENTION_CODES {
            pad[PAD_DIGITS] = code;
            assert!(parse(&build(PAD_MESSAGE, 1, &pad).unwrap()).is_ok());
        }
        pad[PAD_DIGITS] = 5; // A40: 30 days removed, rejected
        assert_eq!(
            parse(&build(PAD_MESSAGE, 1, &pad).unwrap()),
            Err(Error::Body)
        );
        // Digits alone without a retention code (old format) are rejected.
        assert_eq!(
            parse(&build(PAD_MESSAGE, 1, &[1; PAD_DIGITS]).unwrap()),
            Err(Error::Body)
        );
        assert_eq!(
            parse(&build(PAD_MESSAGE, 1, &[1; PAD_BODY + 1]).unwrap()),
            Err(Error::Body)
        );
    }

    #[test]
    fn a40_text_message_fixed_size_and_charset() {
        let mut t = vec![0u8; TEXT_BODY];
        t[1..3].copy_from_slice(&1u16.to_be_bytes());
        for (i, b) in t[3..].iter_mut().enumerate() {
            *b = (i % usize::from(TEXT_GLYPHS)) as u8;
        }
        let parse_t = |t: &[u8]| parse(&build(TEXT_MESSAGE, 1, t).unwrap());
        assert!(parse_t(&t).is_ok());
        for code in RETENTION_CODES {
            t[0] = code;
            assert!(parse_t(&t).is_ok(), "{code}");
        }
        for bad in [5u8, 8, 255] {
            t[0] = bad;
            assert_eq!(parse_t(&t), Err(Error::Body), "{bad}");
        }
        t[0] = 0;
        // Length 1..=600.
        for (len, ok) in [
            (0u16, false),
            (1, true),
            (600, true),
            (601, false),
            (u16::MAX, false),
        ] {
            t[1..3].copy_from_slice(&len.to_be_bytes());
            assert_eq!(parse_t(&t).is_ok(), ok, "{len}");
        }
        t[1..3].copy_from_slice(&5u16.to_be_bytes());
        // A byte outside the character set is rejected also in the padding.
        for at in [3, 7, TEXT_BODY - 1] {
            let keep = t[at];
            t[at] = TEXT_GLYPHS;
            assert_eq!(parse_t(&t), Err(Error::Body), "{at}");
            t[at] = 255;
            assert_eq!(parse_t(&t), Err(Error::Body), "{at}");
            t[at] = keep;
        }
        // Fixed size.
        assert_eq!(parse_t(&t[..TEXT_BODY - 1]), Err(Error::Body));
        let mut long = t.clone();
        long.push(0);
        assert_eq!(parse_t(&long), Err(Error::Body));
        assert!(parse_t(&t).is_ok());
    }

    #[test]
    fn property_arbitrary_bytes_never_panic() {
        let mut r = Rng(0x0123_4567_89AB_CDEF);
        for _ in 0..3000 {
            let any = r.below(20000);
            let class = [CLASS_1K, CLASS_1K, 4096, any][r.below(4)];
            let mut f = r.bytes(class);
            if r.below(2) == 0 && f.len() > 1 {
                f[0] = VERSION; // reaches the deeper checks
                f[1] = DIRECT[r.below(DIRECT.len())];
            }
            let _ = parse(&f);
        }
    }
}
