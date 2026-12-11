//! Assembly of a chunked signed message (A23/P2, review 05 section 5.3).
//!
//! ```text
//! input     = (body_len(2, BE) ‖ SIGNED_PART body){count}   // chunks in order
//! body   = msg_id(8) ‖ index(1) ‖ count(1) ‖ data
//! assembled = data_0 ‖ data_1 ‖ … = inner_type(1) ‖ payload_len(2) ‖ payload ‖ ed25519(64) ‖ mldsa87(4627)
//! ```
//!
//! The parser sees no keys and does not verify signatures (the main process does that on the assembled
//! message). It checks the structure and returns field offsets into the assembled buffer.
//!
//! SECURITY-REVIEW: canonical form (all chunks but the last are full, count is the smallest
//! possible), so the same message cannot be encoded in several ways; every length is checked
//! before reading; only defined inner types are accepted (STATUS; DELETE_CONVERSATION A32/E5;
//! HANDSHAKE A36, the only one allowed up to 16 chunks).

use crate::frame::{
    DELETE_CONVERSATION, DELETE_MESSAGE, HANDSHAKE, PAD_COMPROMISED, PART_COUNT_MAX,
    PART_COUNT_MAX_SIGNED, PART_COUNT_MIN, PART_DATA_MAX, PART_HEADER, REVOCATION, STATUS,
};
use crate::Error;

pub const ED25519_SIG: usize = 64;
pub const MLDSA87_SIG: usize = 4627;
/// inner_type(1) ‖ payload_len(2).
pub const INNER_HEADER: usize = 3;
pub const SIGS: usize = ED25519_SIG + MLDSA87_SIG;
/// STATUS codes whose payload is the code alone.
pub const STATUS_MAX: u8 = 0x09;
/// A25/G9: third-party notice, payload = 0x0A ‖ HMAC-SHA256 tag (32).
pub const STATUS_REPORTED: u8 = 0x0A;
pub const REPORT_TAG: usize = 32;
/// A39/L1: the pad identifier is five digits.
pub const PAD_ID_MAX: u32 = 99_999;
/// Length of the output array for JNI.
pub const SIGNED_FIELDS: usize = 7;

/// HANDSHAKE payload (A36, review 08 section 1).
pub const HS_REQUEST: u8 = 1;
pub const HS_RESPONSE: u8 = 2;
pub const HS_FINAL: u8 = 3;
pub const HS_CHALLENGE: usize = 32;
/// ECDSA P-256 DER signature.
pub const HS_SIG_MIN: usize = 8;
pub const HS_SIG_MAX: usize = 72;
pub const HS_CHAIN_MAX: usize = 10240;
pub const HS_CERTS_MIN: usize = 2;
pub const HS_CERTS_MAX: usize = 6;
pub const HS_CERT_MAX: usize = 4096;

/// Assembled message: the fields point into the assembled buffer (concatenation of the data fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assembled {
    pub msg_id: u64,
    pub inner_type: u8,
    pub payload_off: usize,
    pub payload_len: usize,
    pub ed_off: usize,
    pub ml_off: usize,
    pub total_len: usize,
}

impl Assembled {
    pub fn to_array(self) -> [u64; SIGNED_FIELDS] {
        [
            self.msg_id,
            u64::from(self.inner_type),
            self.payload_off as u64,
            self.payload_len as u64,
            self.ed_off as u64,
            self.ml_off as u64,
            self.total_len as u64,
        ]
    }
}

/// Payload rule per inner type. Only defined types; the others are rejected until their format
/// is decided.
fn check_payload(inner_type: u8, payload: &[u8]) -> Result<(), Error> {
    match inner_type {
        STATUS => match payload {
            [code] if (1..=STATUS_MAX).contains(code) => Ok(()),
            [STATUS_REPORTED, tag @ ..] if tag.len() == REPORT_TAG => Ok(()),
            _ => Err(Error::Body),
        },
        // A32/E5: empty; the signature context binds the direction and the conversation.
        DELETE_CONVERSATION if payload.is_empty() => Ok(()),
        DELETE_CONVERSATION => Err(Error::Body),
        HANDSHAKE => check_handshake(payload),
        // A37/G8: revocation, empty payload; the signature context binds the sender and the receiver.
        REVOCATION if payload.is_empty() => Ok(()),
        REVOCATION => Err(Error::Body),
        // A39/L1: identifier of the compromised pad, exactly 4 bytes big endian, 0..=99999.
        PAD_COMPROMISED => match payload {
            [a, b, c, d] if u32::from_be_bytes([*a, *b, *c, *d]) <= PAD_ID_MAX => Ok(()),
            _ => Err(Error::Body),
        },
        // A40/V5: counter of the message to delete, exactly 8 bytes, ≠ 0 (counters start at one).
        DELETE_MESSAGE => match payload {
            [_, _, _, _, _, _, _, _] if payload.iter().any(|b| *b != 0) => Ok(()),
            _ => Err(Error::Body),
        },
        _ => Err(Error::Type),
    }
}

/// A36 (review 08 section 1): `1 ‖ c` or `2|3 ‖ c_ver ‖ c_att ‖ sig_len ‖ sig ‖ chain`.
/// The chain DER is parsed separately (`attest.rs`); only the framing `(u16 len ‖ DER){2..=6}` here.
// SECURITY-REVIEW: every length before reading; the chain framing must be consumed exactly.
fn check_handshake(payload: &[u8]) -> Result<(), Error> {
    let (step, rest) = payload.split_first().ok_or(Error::Body)?;
    match *step {
        HS_REQUEST if rest.len() == HS_CHALLENGE => Ok(()),
        HS_RESPONSE | HS_FINAL => {
            let after = rest.get(2 * HS_CHALLENGE..).ok_or(Error::Body)?;
            let (sig_len, after) = after.split_first().ok_or(Error::Body)?;
            let sig_len = usize::from(*sig_len);
            if !(HS_SIG_MIN..=HS_SIG_MAX).contains(&sig_len) {
                return Err(Error::Body);
            }
            let chain = after.get(sig_len..).ok_or(Error::Body)?;
            if chain.is_empty() || chain.len() > HS_CHAIN_MAX {
                return Err(Error::Body);
            }
            let mut at = chain;
            let mut certs = 0usize;
            while !at.is_empty() {
                let (len, tail) = at.split_first_chunk::<2>().ok_or(Error::Body)?;
                let len = usize::from(u16::from_be_bytes(*len));
                if len == 0 || len > HS_CERT_MAX {
                    return Err(Error::Body);
                }
                at = tail.get(len..).ok_or(Error::Body)?;
                certs = certs.checked_add(1).ok_or(Error::Body)?;
                if certs > HS_CERTS_MAX {
                    return Err(Error::Body);
                }
            }
            if certs < HS_CERTS_MIN {
                return Err(Error::Body);
            }
            Ok(())
        }
        _ => Err(Error::Body),
    }
}

/// The smallest chunk count that fits `total` bytes.
fn parts_needed(total: usize) -> Option<usize> {
    total
        .checked_add(PART_DATA_MAX.checked_sub(1)?)?
        .checked_div(PART_DATA_MAX)
}

pub fn assemble(input: &[u8]) -> Result<Assembled, Error> {
    // Max input: 16 × (2 + 10 + 1002) (A36/H1; for other types ≤ 8 is checked from the header).
    let max_input = usize::from(PART_COUNT_MAX)
        .checked_mul(2 + PART_HEADER + PART_DATA_MAX)
        .ok_or(Error::Length)?;
    if input.is_empty() || input.len() > max_input {
        return Err(Error::Length);
    }
    let mut rest = input;
    let mut data: Vec<&[u8]> = Vec::with_capacity(usize::from(PART_COUNT_MAX));
    let mut first: Option<(u64, u8)> = None;
    while !rest.is_empty() {
        let (len_bytes, after) = rest.split_first_chunk::<2>().ok_or(Error::Length)?;
        let len = usize::from(u16::from_be_bytes(*len_bytes));
        let body = after.get(..len).ok_or(Error::Length)?;
        rest = after.get(len..).ok_or(Error::Length)?;
        let (msg_id, index, count, chunk) = match body {
            [m0, m1, m2, m3, m4, m5, m6, m7, i, c, d @ ..] => (
                u64::from_be_bytes([*m0, *m1, *m2, *m3, *m4, *m5, *m6, *m7]),
                *i,
                *c,
                d,
            ),
            _ => return Err(Error::Body),
        };
        if msg_id == 0
            || !(PART_COUNT_MIN..=PART_COUNT_MAX).contains(&count)
            || chunk.is_empty()
            || chunk.len() > PART_DATA_MAX
        {
            return Err(Error::Body);
        }
        match first {
            None => first = Some((msg_id, count)),
            Some((m, c)) if m == msg_id && c == count => {}
            Some(_) => return Err(Error::Parts),
        }
        if usize::from(index) != data.len() || data.len() >= usize::from(count) {
            return Err(Error::Parts);
        }
        data.push(chunk);
    }
    let (msg_id, count) = first.ok_or(Error::Length)?;
    if data.len() != usize::from(count) {
        return Err(Error::Parts);
    }
    // Canonical form: all but the last are full.
    let (last, full) = data.split_last().ok_or(Error::Parts)?;
    if full.iter().any(|d| d.len() != PART_DATA_MAX) {
        return Err(Error::Parts);
    }
    let total = full
        .len()
        .checked_mul(PART_DATA_MAX)
        .and_then(|n| n.checked_add(last.len()))
        .ok_or(Error::Length)?;
    if parts_needed(total) != Some(data.len()) {
        return Err(Error::Parts);
    }
    // The header is at the start of the first chunk (data_0 ≥ 1002 bytes, because count ≥ 2 and chunks are full).
    let head = data
        .first()
        .and_then(|d| d.get(..INNER_HEADER))
        .ok_or(Error::Length)?;
    let (inner_type, payload_len) = match head {
        [t, l0, l1] => (*t, usize::from(u16::from_be_bytes([*l0, *l1]))),
        _ => return Err(Error::Length),
    };
    // A36/H1: more than 8 chunks only for HANDSHAKE.
    if inner_type != HANDSHAKE && count > PART_COUNT_MAX_SIGNED {
        return Err(Error::Parts);
    }
    let expected = INNER_HEADER
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(SIGS))
        .ok_or(Error::Length)?;
    if expected != total {
        return Err(Error::Length);
    }
    let payload_end = INNER_HEADER.checked_add(payload_len).ok_or(Error::Length)?;
    // The payload may cross a chunk boundary: copy a small payload together (at most total bytes).
    let joined: Vec<u8> = data.iter().flat_map(|d| d.iter().copied()).collect();
    let payload = joined.get(INNER_HEADER..payload_end).ok_or(Error::Length)?;
    check_payload(inner_type, payload)?;
    let ml_off = payload_end.checked_add(ED25519_SIG).ok_or(Error::Length)?;
    Ok(Assembled {
        msg_id,
        inner_type,
        payload_off: INNER_HEADER,
        payload_len,
        ed_off: payload_end,
        ml_off,
        total_len: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sender side for tests: assembled message → chunk bodies.
    fn split(msg_id: u64, assembled: &[u8]) -> Vec<Vec<u8>> {
        let chunks: Vec<&[u8]> = assembled.chunks(PART_DATA_MAX).collect();
        let count = chunks.len() as u8;
        chunks
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut b = msg_id.to_be_bytes().to_vec();
                b.push(i as u8);
                b.push(count);
                b.extend_from_slice(c);
                b
            })
            .collect()
    }

    fn input(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut v = Vec::new();
        for p in parts {
            v.extend_from_slice(&(p.len() as u16).to_be_bytes());
            v.extend_from_slice(p);
        }
        v
    }

    fn status(code: u8) -> Vec<u8> {
        let mut a = vec![STATUS, 0, 1, code];
        a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
        a
    }

    #[test]
    fn status_round_trip() {
        let a = status(0x05);
        let parts = split(42, &a);
        assert_eq!(parts.len(), 5); // 4 695 bytes → 5 pieces (review 05)
        let got = assemble(&input(&parts)).unwrap();
        assert_eq!(
            got,
            Assembled {
                msg_id: 42,
                inner_type: STATUS,
                payload_off: 3,
                payload_len: 1,
                ed_off: 4,
                ml_off: 68,
                total_len: a.len()
            }
        );
        assert_eq!(got.ml_off + MLDSA87_SIG, got.total_len);
    }

    #[test]
    fn status_codes_bounded() {
        for code in 1..=STATUS_MAX {
            assert!(assemble(&input(&split(1, &status(code)))).is_ok());
        }
        for code in [0, STATUS_REPORTED, STATUS_REPORTED + 1, 0xFF] {
            assert_eq!(
                assemble(&input(&split(1, &status(code)))),
                Err(Error::Body),
                "{code:#x}"
            );
        }
        // A25/G9: 0x0A only with a 32-byte tag; other codes exactly 1 byte.
        for (code, len) in [
            (STATUS_REPORTED, REPORT_TAG),
            (STATUS_REPORTED, 31),
            (STATUS_REPORTED, 33),
            (1, 32),
        ] {
            let mut r = vec![STATUS, 0, (1 + len) as u8, code];
            r.extend(vec![7u8; len]);
            r.extend(vec![1u8; SIGS]);
            let got = assemble(&input(&split(1, &r)));
            if code == STATUS_REPORTED && len == REPORT_TAG {
                assert_eq!(got.map(|a| a.payload_len), Ok(33));
            } else {
                assert_eq!(got, Err(Error::Body), "{code} {len}");
            }
        }
        // STATUS payload exactly 1 byte.
        let mut two = vec![STATUS, 0, 2, 1, 1];
        two.extend(vec![1u8; SIGS]);
        assert_eq!(assemble(&input(&split(1, &two))), Err(Error::Body));
    }

    /// A32/E5: DELETE_CONVERSATION, empty payload; the context binds the direction and the conversation.
    fn delete_conversation() -> Vec<u8> {
        let mut a = vec![DELETE_CONVERSATION, 0, 0];
        a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
        a
    }

    #[test]
    fn delete_conversation_round_trip() {
        let a = delete_conversation();
        let parts = split(9, &a);
        assert_eq!(parts.len(), 5);
        let got = assemble(&input(&parts)).unwrap();
        assert_eq!(
            got,
            Assembled {
                msg_id: 9,
                inner_type: DELETE_CONVERSATION,
                payload_off: 3,
                payload_len: 0,
                ed_off: 3,
                ml_off: 67,
                total_len: a.len()
            }
        );
    }

    #[test]
    fn revocation_empty_payload_only() {
        let mut a = vec![REVOCATION, 0, 0];
        a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
        let got = assemble(&input(&split(3, &a))).unwrap();
        assert_eq!((got.inner_type, got.payload_len), (REVOCATION, 0));
        let mut one = vec![REVOCATION, 0, 1, 0];
        one.extend(vec![1u8; SIGS]);
        assert_eq!(assemble(&input(&split(1, &one))), Err(Error::Body));
    }

    #[test]
    fn pad_compromised_carries_pad_id_only() {
        // A39/L1: exactly 4 bytes big endian, 0..=99999.
        for (id, ok) in [
            (0u32, true),
            (12_345, true),
            (99_999, true),
            (100_000, false),
            (u32::MAX, false),
        ] {
            let mut a = vec![PAD_COMPROMISED, 0, 4];
            a.extend(id.to_be_bytes());
            a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
            let got = assemble(&input(&split(4, &a)));
            if ok {
                assert_eq!(
                    got.map(|g| (g.inner_type, g.payload_len)),
                    Ok((PAD_COMPROMISED, 4)),
                    "{id}"
                );
            } else {
                assert_eq!(got, Err(Error::Body), "{id}");
            }
        }
        for len in [0usize, 3, 5] {
            let mut a = vec![PAD_COMPROMISED, 0, len as u8];
            a.extend(vec![0u8; len]);
            a.extend(vec![1u8; SIGS]);
            assert_eq!(
                assemble(&input(&split(4, &a))),
                Err(Error::Body),
                "pituus {len}"
            );
        }
    }

    #[test]
    fn a40_delete_message_carries_nonzero_counter() {
        for (counter, ok) in [(1u64, true), (u64::MAX, true), (0, false)] {
            let mut a = vec![DELETE_MESSAGE, 0, 8];
            a.extend(counter.to_be_bytes());
            a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
            let got = assemble(&input(&split(4, &a)));
            if ok {
                assert_eq!(
                    got.map(|g| (g.inner_type, g.payload_len)),
                    Ok((DELETE_MESSAGE, 8))
                );
            } else {
                assert_eq!(got, Err(Error::Body));
            }
        }
        for len in [0usize, 7, 9] {
            let mut a = vec![DELETE_MESSAGE, 0, len as u8];
            a.extend(vec![1u8; len]);
            a.extend(vec![1u8; SIGS]);
            assert_eq!(assemble(&input(&split(4, &a))), Err(Error::Body), "{len}");
        }
    }
    #[test]
    fn delete_conversation_payload_must_be_empty() {
        let mut one = vec![DELETE_CONVERSATION, 0, 1, 0];
        one.extend(vec![1u8; SIGS]);
        assert_eq!(assemble(&input(&split(1, &one))), Err(Error::Body));
    }

    #[test]
    fn undefined_inner_types_rejected() {
        // Only defined inner types (A39: PAD_COMPROMISED included); others are always rejected.
        for t in (0u8..=255).filter(|t| {
            ![
                STATUS,
                DELETE_CONVERSATION,
                HANDSHAKE,
                REVOCATION,
                PAD_COMPROMISED,
                DELETE_MESSAGE,
            ]
            .contains(t)
        }) {
            let mut a = status(1);
            a[0] = t;
            assert_eq!(assemble(&input(&split(1, &a))), Err(Error::Type), "{t:#x}");
        }
    }

    #[test]
    fn order_identity_and_count_enforced() {
        let parts = split(7, &status(2));
        let mut swapped = parts.clone();
        swapped.swap(1, 2);
        assert_eq!(assemble(&input(&swapped)), Err(Error::Parts));
        let mut dup = parts.clone();
        dup[2] = dup[1].clone();
        assert_eq!(assemble(&input(&dup)), Err(Error::Parts));
        // Different msg_id in between.
        let mut mixed = parts.clone();
        mixed[3][7] ^= 1;
        assert_eq!(assemble(&input(&mixed)), Err(Error::Parts));
        // Contradictory count.
        let mut c = parts.clone();
        c[4][9] = 6;
        assert!(assemble(&input(&c)).is_err());
        // Missing or extra chunk.
        assert_eq!(assemble(&input(&parts[..4])), Err(Error::Parts));
        let mut extra = parts.clone();
        extra.push(parts[4].clone());
        assert_eq!(assemble(&input(&extra)), Err(Error::Parts));
        // msg_id 0 is not accepted (starts at one like the counter).
        assert_eq!(assemble(&input(&split(0, &status(2)))), Err(Error::Body));
    }

    #[test]
    fn non_canonical_split_rejected() {
        let a = status(3);
        // The same content in six chunks (shorter middle chunk): rejected.
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let cuts = [0, 1002, 2004, 3006, 4000, 4008, a.len()];
        for i in 0..6 {
            let mut b = 9u64.to_be_bytes().to_vec();
            b.push(i as u8);
            b.push(6);
            b.extend_from_slice(&a[cuts[i]..cuts[i + 1]]);
            parts.push(b);
        }
        assert_eq!(assemble(&input(&parts)), Err(Error::Parts));
    }

    #[test]
    fn length_mismatch_rejected() {
        // payload_len does not match the total length.
        let mut a = status(1);
        a[2] = 2;
        assert_eq!(assemble(&input(&split(1, &a))), Err(Error::Length));
        let mut short = status(1);
        short.pop();
        assert_eq!(assemble(&input(&split(1, &short))), Err(Error::Length));
        let mut long = status(1);
        long.push(0);
        assert_eq!(assemble(&input(&split(1, &long))), Err(Error::Length));
        assert_eq!(assemble(&[]), Err(Error::Length));
        assert_eq!(assemble(&vec![0u8; 16 * 1014 + 1]), Err(Error::Length));
    }

    /// A36: HANDSHAKE message for tests. The signatures are filler (the parser does not check them).
    fn handshake(payload: &[u8]) -> Vec<u8> {
        let mut a = vec![HANDSHAKE];
        a.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        a.extend_from_slice(payload);
        a.extend((0..SIGS).map(|i| (i % 251) as u8 + 1));
        a
    }

    fn chain(sizes: &[usize]) -> Vec<u8> {
        let mut v = Vec::new();
        for s in sizes {
            v.extend_from_slice(&(*s as u16).to_be_bytes());
            v.extend(std::iter::repeat_n(0x30u8, *s));
        }
        v
    }

    fn response(step: u8, sig_len: usize, chain: &[u8]) -> Vec<u8> {
        let mut p = vec![step];
        p.extend([7u8; 2 * HS_CHALLENGE]);
        p.push(sig_len as u8);
        p.extend(std::iter::repeat_n(0x02u8, sig_len));
        p.extend_from_slice(chain);
        p
    }

    #[test]
    fn handshake_request_round_trip() {
        let mut p = vec![HS_REQUEST];
        p.extend([9u8; HS_CHALLENGE]);
        let a = handshake(&p);
        let parts = split(11, &a);
        assert_eq!(parts.len(), 5);
        let got = assemble(&input(&parts)).unwrap();
        assert_eq!(
            (got.inner_type, got.payload_len, got.total_len),
            (HANDSHAKE, 33, a.len())
        );
        for bad in [31usize, 33] {
            let mut q = vec![HS_REQUEST];
            q.extend(vec![9u8; bad]);
            assert_eq!(
                assemble(&input(&split(1, &handshake(&q)))),
                Err(Error::Body),
                "{bad}"
            );
        }
    }

    #[test]
    fn handshake_response_largest_fits_sixteen_parts() {
        // 3 × (2 + 3 411) = 10 239 ≤ 10 240; payload 10 377 → 16 chunks (A36/H1).
        let c = chain(&[3411, 3411, 3411]);
        for step in [HS_RESPONSE, HS_FINAL] {
            let a = handshake(&response(step, HS_SIG_MAX, &c));
            let parts = split(12, &a);
            assert_eq!(parts.len(), 16);
            let got = assemble(&input(&parts)).unwrap();
            assert_eq!(
                (got.inner_type, got.payload_len),
                (HANDSHAKE, 1 + 64 + 1 + 72 + 10239)
            );
        }
        // A typical Keystore chain (EC StrongBox, 4 certificates) fits in fewer chunks.
        let typical = handshake(&response(HS_RESPONSE, 71, &chain(&[1015, 566, 987, 1379])));
        assert!(assemble(&input(&split(13, &typical))).is_ok());
    }

    #[test]
    fn handshake_response_bounds_rejected() {
        let ok = chain(&[600, 500]);
        assert!(assemble(&input(&split(
            1,
            &handshake(&response(HS_RESPONSE, 70, &ok))
        )))
        .is_ok());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("sig 7", response(HS_RESPONSE, HS_SIG_MIN - 1, &ok)),
            ("sig 73", response(HS_RESPONSE, HS_SIG_MAX + 1, &ok)),
            ("1 cert", response(HS_RESPONSE, 70, &chain(&[600]))),
            ("7 certs", response(HS_RESPONSE, 70, &chain(&[100; 7]))),
            ("cert 0", response(HS_RESPONSE, 70, &chain(&[600, 0, 500]))),
            ("cert 4097", response(HS_RESPONSE, 70, &chain(&[4097, 500]))),
            (
                "chain 10241",
                response(HS_RESPONSE, 70, &chain(&[4096, 4096, 2043])),
            ),
            ("empty chain", response(HS_RESPONSE, 70, &[])),
            ("step 0", response(0, 70, &ok)),
            ("step 4", response(4, 70, &ok)),
        ];
        for (name, p) in cases {
            assert_eq!(
                assemble(&input(&split(1, &handshake(&p)))),
                Err(Error::Body),
                "{name}"
            );
        }
        // The framing is not consumed exactly: an extra byte or a truncated certificate.
        let mut trailing = response(HS_RESPONSE, 70, &ok);
        trailing.push(0);
        assert_eq!(
            assemble(&input(&split(1, &handshake(&trailing)))),
            Err(Error::Body)
        );
        let mut cut = response(HS_RESPONSE, 70, &ok);
        cut.pop();
        assert_eq!(
            assemble(&input(&split(1, &handshake(&cut)))),
            Err(Error::Body)
        );
        // Payload too short for the challenges.
        assert_eq!(
            assemble(&input(&split(1, &handshake(&[HS_RESPONSE; 40])))),
            Err(Error::Body)
        );
    }

    #[test]
    fn more_than_eight_parts_only_for_handshake() {
        // STATUS header, 6 000-byte payload → 11 chunks: rejected because of the chunk count (A36/H1).
        let mut a = vec![STATUS];
        a.extend_from_slice(&6000u16.to_be_bytes());
        a.extend(vec![1u8; 6000 + SIGS]);
        let parts = split(1, &a);
        assert_eq!(parts.len(), 11);
        assert_eq!(assemble(&input(&parts)), Err(Error::Parts));
        // Never more than 16 chunks.
        let mut big = vec![HANDSHAKE];
        big.extend_from_slice(&12000u16.to_be_bytes());
        big.extend(vec![1u8; 12000 + SIGS]);
        assert!(assemble(&input(&split(1, &big))).is_err());
    }

    #[test]
    fn handshake_every_truncation_and_mutation_safe() {
        let inp = input(&split(
            4,
            &handshake(&response(HS_FINAL, 70, &chain(&[900, 700, 500]))),
        ));
        for n in (0..inp.len()).step_by(7) {
            assert!(assemble(&inp[..n]).is_err(), "{n}");
        }
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut m = inp.clone();
            let at = (x % m.len() as u64) as usize;
            m[at] ^= 1 << (x >> 61);
            let _ = assemble(&m);
        }
    }

    #[test]
    fn every_truncation_rejected_without_panic() {
        let inp = input(&split(3, &status(4)));
        for n in 0..inp.len() {
            assert!(assemble(&inp[..n]).is_err(), "{n}");
        }
    }

    #[test]
    fn property_mutations_never_panic_and_stay_consistent() {
        let base = input(&split(5, &status(1)));
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        for _ in 0..3000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut m = base.clone();
            let at = (x % m.len() as u64) as usize;
            m[at] ^= 1 << (x >> 61);
            if let Ok(a) = assemble(&m) {
                // The change hit signature or filler bytes: the structure stays the same.
                assert_eq!(
                    (a.inner_type, a.payload_len, a.total_len),
                    (STATUS, 1, 3 + 1 + SIGS)
                );
            }
        }
    }
}
