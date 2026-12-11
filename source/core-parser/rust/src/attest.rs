//! Parsing of the Android Key Attestation chain (A34/G4).
//!
//! Input = `(len:u16 BE ‖ X.509 DER)*` (same as `DeviceChain`), leaf first, 2–6 certificates. The parser checks only the DER structure
//! and returns field offsets in the input; signatures, roots, revocations and conditions
//! are checked by the main process (G1–G3, G5). No cryptography, no keys.
//!
//! SECURITY-REVIEW: DER is strict: definite length only (no indefinite), minimal length and
//! tag encoding, every TLV stays within its parent, BOOLEAN only 0x00/0xFF, integers
//! non-negative and ≤ 8 bytes. Attestation extension only in the leaf, once. A repeated tag
//! in an authorization list = error.

use crate::Error;

pub const MIN_CERTS: usize = 2;
pub const MAX_CERTS: usize = 6;
pub const MAX_CERT: usize = 4096;
pub const CERT_FIELDS: usize = 13;
pub const LEAF_FIELDS: usize = 20;
pub const MAX_DIGESTS: usize = 4;
/// `[count] + MAX_CERTS × CERT_FIELDS + LEAF_FIELDS`.
pub const ATTEST_FIELDS: usize = 1 + MAX_CERTS * CERT_FIELDS + LEAF_FIELDS;

/// Signature algorithms (the main process picks the verifier from these).
pub const SIG_ECDSA_SHA256: i64 = 1;
pub const SIG_ECDSA_SHA384: i64 = 2;
pub const SIG_RSA_SHA256: i64 = 3;
pub const SIG_RSA_SHA384: i64 = 4;
pub const SIG_RSA_SHA512: i64 = 5;

const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_RSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_RSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
/// 1.3.6.1.4.1.11129.2.1.17 (KeyDescription).
const OID_KEY_DESCRIPTION: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];

const UNIVERSAL: u8 = 0;
const CONTEXT: u8 = 2;
const T_BOOLEAN: u32 = 1;
const T_INTEGER: u32 = 2;
const T_BIT_STRING: u32 = 3;
const T_OCTET_STRING: u32 = 4;
const T_OID: u32 = 6;
const T_ENUMERATED: u32 = 10;
const T_SEQUENCE: u32 = 16;
const T_SET: u32 = 17;

const TAG_ROOT_OF_TRUST: u32 = 704;
const TAG_OS_PATCH_LEVEL: u32 = 706;
const TAG_APPLICATION_ID: u32 = 709;

#[derive(Clone, Copy)]
struct Tlv {
    class: u8,
    constructed: bool,
    tag: u32,
    start: usize,
    end: usize,
}

impl Tlv {
    fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
    fn is(&self, class: u8, constructed: bool, tag: u32) -> bool {
        self.class == class && self.constructed == constructed && self.tag == tag
    }
}

fn byte(b: &[u8], i: usize) -> Result<u8, Error> {
    b.get(i).copied().ok_or(Error::Length)
}

fn add(a: usize, b: usize) -> Result<usize, Error> {
    a.checked_add(b).ok_or(Error::Length)
}

/// One TLV at `pos`, which must fit within `end`. Returns the TLV and the next position.
fn tlv(b: &[u8], pos: usize, end: usize) -> Result<(Tlv, usize), Error> {
    if end > b.len() || pos >= end {
        return Err(Error::Length);
    }
    let b0 = byte(b, pos)?;
    let class = b0 >> 6;
    let constructed = b0 & 0x20 != 0;
    let mut p = add(pos, 1)?;
    let mut tag = u32::from(b0 & 0x1F);
    if tag == 0x1F {
        // Multi-byte tag: base-128, minimal, at most 4 bytes, value ≥ 31.
        tag = 0;
        let mut n = 0u8;
        loop {
            let t = byte(b, p)?;
            p = add(p, 1)?;
            if n == 0 && t == 0x80 {
                return Err(Error::Body);
            }
            tag = tag.checked_shl(7).ok_or(Error::Body)? | u32::from(t & 0x7F);
            n = n.checked_add(1).ok_or(Error::Body)?;
            if n > 4 {
                return Err(Error::Body);
            }
            if t & 0x80 == 0 {
                break;
            }
        }
        if tag < 0x1F {
            return Err(Error::Body);
        }
    }
    let l0 = byte(b, p)?;
    p = add(p, 1)?;
    let len = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7F);
        if n == 0 || n > 4 {
            return Err(Error::Body); // indefinite or too long
        }
        let mut v = 0usize;
        for i in 0..n {
            let x = byte(b, add(p, i)?)?;
            if i == 0 && x == 0 {
                return Err(Error::Body);
            }
            v = v.checked_shl(8).ok_or(Error::Length)? | usize::from(x);
        }
        p = add(p, n)?;
        if v < 0x80 {
            return Err(Error::Body);
        }
        v
    };
    let e = add(p, len)?;
    if e > end {
        return Err(Error::Length);
    }
    Ok((
        Tlv {
            class,
            constructed,
            tag,
            start: p,
            end: e,
        },
        e,
    ))
}

fn expect(
    b: &[u8],
    pos: usize,
    end: usize,
    class: u8,
    constructed: bool,
    tag: u32,
) -> Result<(Tlv, usize), Error> {
    let (t, next) = tlv(b, pos, end)?;
    if !t.is(class, constructed, tag) {
        return Err(Error::Type);
    }
    Ok((t, next))
}

fn slice(b: &[u8], t: Tlv) -> Result<&[u8], Error> {
    b.get(t.start..t.end).ok_or(Error::Length)
}

/// Non-negative integer (INTEGER/ENUMERATED), ≤ 8 bytes, minimal.
fn uint(b: &[u8], t: Tlv) -> Result<i64, Error> {
    let v = slice(b, t)?;
    let first = *v.first().ok_or(Error::Body)?;
    if first & 0x80 != 0 {
        return Err(Error::Body);
    }
    if v.len() > 1 && first == 0 && v.get(1).is_some_and(|x| x & 0x80 == 0) {
        return Err(Error::Body);
    }
    let digits = if first == 0 {
        v.get(1..).ok_or(Error::Body)?
    } else {
        v
    };
    if digits.len() > 8 {
        return Err(Error::Body);
    }
    let mut r: u64 = 0;
    for &d in digits {
        r = r.checked_shl(8).ok_or(Error::Body)? | u64::from(d);
    }
    i64::try_from(r).map_err(|_| Error::Body)
}

fn int_field(b: &[u8], pos: usize, end: usize, tag: u32) -> Result<(i64, usize), Error> {
    let (t, next) = expect(b, pos, end, UNIVERSAL, false, tag)?;
    Ok((uint(b, t)?, next))
}

/// Structure of one certificate.
#[derive(Clone, Copy, Default)]
struct Cert {
    tbs: (usize, usize),
    sig_alg: i64,
    sig: (usize, usize),
    spki: (usize, usize),
    serial: (usize, usize),
    issuer: (usize, usize),
    subject: (usize, usize),
    /// The OCTET STRING content of KeyDescription, if the extension is present.
    key_description: Option<Tlv>,
}

fn span(t: Tlv) -> (usize, usize) {
    (t.start, t.len())
}

/// The whole TLV with its header (`tbs` and `spki` are checked/used as such).
fn whole(pos: usize, t: Tlv) -> Result<(usize, usize), Error> {
    Ok((pos, t.end.checked_sub(pos).ok_or(Error::Length)?))
}

fn sig_alg(b: &[u8], t: Tlv) -> Result<i64, Error> {
    let (oid, next) = expect(b, t.start, t.end, UNIVERSAL, false, T_OID)?;
    let o = slice(b, oid)?;
    let (kind, rsa) = if o == OID_ECDSA_SHA256 {
        (SIG_ECDSA_SHA256, false)
    } else if o == OID_ECDSA_SHA384 {
        (SIG_ECDSA_SHA384, false)
    } else if o == OID_RSA_SHA256 {
        (SIG_RSA_SHA256, true)
    } else if o == OID_RSA_SHA384 {
        (SIG_RSA_SHA384, true)
    } else if o == OID_RSA_SHA512 {
        (SIG_RSA_SHA512, true)
    } else {
        return Err(Error::Kind);
    };
    // RSA: NULL parameter (05 00). ECDSA: no parameters (RFC 5758) or NULL, which Android Keystore
    // writes into the leaf. Anything else = error.
    let rest = slice(b, t)?
        .get(oid.end.checked_sub(t.start).ok_or(Error::Length)?..)
        .ok_or(Error::Length)?;
    let ok = rest == [0x05, 0x00] || (!rsa && next == t.end);
    if !ok {
        return Err(Error::Body);
    }
    Ok(kind)
}

fn cert(b: &[u8], start: usize, end: usize) -> Result<Cert, Error> {
    let (c, after) = expect(b, start, end, UNIVERSAL, true, T_SEQUENCE)?;
    if after != end {
        return Err(Error::Length);
    }
    let tbs_pos = c.start;
    let (tbs, p) = expect(b, tbs_pos, c.end, UNIVERSAL, true, T_SEQUENCE)?;
    let alg_pos = p;
    let (alg, p) = expect(b, p, c.end, UNIVERSAL, true, T_SEQUENCE)?;
    let (sigv, p) = expect(b, p, c.end, UNIVERSAL, false, T_BIT_STRING)?;
    if p != c.end {
        return Err(Error::Length);
    }
    // BIT STRING: the first byte = unused bits, must be 0.
    if byte(b, sigv.start)? != 0 || sigv.len() < 2 {
        return Err(Error::Body);
    }
    let mut out = Cert {
        tbs: whole(tbs_pos, tbs)?,
        sig_alg: sig_alg(b, alg)?,
        sig: (
            add(sigv.start, 1)?,
            sigv.len().checked_sub(1).ok_or(Error::Length)?,
        ),
        ..Cert::default()
    };

    // TBSCertificate: [0] version (v3 = 2) mandatory.
    let (ver, mut q) = expect(b, tbs.start, tbs.end, CONTEXT, true, 0)?;
    let (v, vn) = int_field(b, ver.start, ver.end, T_INTEGER)?;
    if v != 2 || vn != ver.end {
        return Err(Error::Version);
    }
    let (serial, n) = expect(b, q, tbs.end, UNIVERSAL, false, T_INTEGER)?;
    if serial.len() == 0 || serial.len() > 21 {
        return Err(Error::Body);
    }
    out.serial = span(serial);
    q = n;
    // The inner algorithm is byte-identical to the outer one.
    let (inner_alg, n) = expect(b, q, tbs.end, UNIVERSAL, true, T_SEQUENCE)?;
    let outer = b.get(alg_pos..alg.end).ok_or(Error::Length)?;
    if b.get(q..inner_alg.end) != Some(outer) {
        return Err(Error::Kind);
    }
    q = n;
    let (issuer, n) = expect(b, q, tbs.end, UNIVERSAL, true, T_SEQUENCE)?;
    out.issuer = span(issuer);
    let (_validity, n) = expect(b, n, tbs.end, UNIVERSAL, true, T_SEQUENCE)?;
    let (subject, n) = expect(b, n, tbs.end, UNIVERSAL, true, T_SEQUENCE)?;
    out.subject = span(subject);
    let spki_pos = n;
    let (spki, n) = expect(b, n, tbs.end, UNIVERSAL, true, T_SEQUENCE)?;
    out.spki = whole(spki_pos, spki)?;
    q = n;
    // Optional [1], [2] and [3] extensions.
    while q < tbs.end {
        let (t, n) = tlv(b, q, tbs.end)?;
        q = n;
        if t.class != CONTEXT || !t.constructed && t.tag == 3 {
            return Err(Error::Type);
        }
        if t.tag != 3 {
            continue;
        }
        let (exts, en) = expect(b, t.start, t.end, UNIVERSAL, true, T_SEQUENCE)?;
        if en != t.end {
            return Err(Error::Length);
        }
        let mut r = exts.start;
        while r < exts.end {
            let (ext, rn) = expect(b, r, exts.end, UNIVERSAL, true, T_SEQUENCE)?;
            r = rn;
            let (oid, mut s) = expect(b, ext.start, ext.end, UNIVERSAL, false, T_OID)?;
            let (maybe_crit, sn) = tlv(b, s, ext.end)?;
            if maybe_crit.is(UNIVERSAL, false, T_BOOLEAN) {
                boolean(b, maybe_crit)?;
                s = sn;
            }
            let (val, sn) = expect(b, s, ext.end, UNIVERSAL, false, T_OCTET_STRING)?;
            if sn != ext.end {
                return Err(Error::Length);
            }
            if slice(b, oid)? == OID_KEY_DESCRIPTION {
                if out.key_description.is_some() {
                    return Err(Error::Body);
                }
                out.key_description = Some(val);
            }
        }
    }
    Ok(out)
}

fn boolean(b: &[u8], t: Tlv) -> Result<bool, Error> {
    match slice(b, t)? {
        [0x00] => Ok(false),
        [0xFF] => Ok(true),
        _ => Err(Error::Body),
    }
}

#[derive(Clone, Copy, Default)]
struct Leaf {
    att_version: i64,
    att_security: i64,
    km_version: i64,
    km_security: i64,
    challenge: (usize, usize),
    boot_key: (usize, usize),
    device_locked: i64,
    boot_state: i64,
    patch_level: i64,
    pkg_count: i64,
    pkg_name: (usize, usize),
    pkg_version: i64,
    digest_count: i64,
    digests: [usize; MAX_DIGESTS],
}

/// Authorization list: picks rootOfTrust (704), osPatchLevel (706) and attestationApplicationId (709).
fn auth_list(
    b: &[u8],
    list: Tlv,
    hardware: bool,
    leaf: &mut Leaf,
    seen: &mut [bool; 3],
) -> Result<(), Error> {
    let mut p = list.start;
    let mut last_tag = 0u32;
    while p < list.end {
        let (e, n) = tlv(b, p, list.end)?;
        p = n;
        if e.class != CONTEXT || !e.constructed {
            return Err(Error::Type);
        }
        // DER: SEQUENCE field tags in ascending order; a repeat = error.
        if e.tag <= last_tag {
            return Err(Error::Body);
        }
        last_tag = e.tag;
        match e.tag {
            TAG_ROOT_OF_TRUST if hardware => {
                let (rot, rn) = expect(b, e.start, e.end, UNIVERSAL, true, T_SEQUENCE)?;
                if rn != e.end {
                    return Err(Error::Length);
                }
                let (key, q) = expect(b, rot.start, rot.end, UNIVERSAL, false, T_OCTET_STRING)?;
                let (locked, q) = expect(b, q, rot.end, UNIVERSAL, false, T_BOOLEAN)?;
                let (state, q) = int_field(b, q, rot.end, T_ENUMERATED)?;
                if q < rot.end {
                    let (_hash, q2) = expect(b, q, rot.end, UNIVERSAL, false, T_OCTET_STRING)?;
                    if q2 != rot.end {
                        return Err(Error::Length);
                    }
                }
                leaf.boot_key = span(key);
                leaf.device_locked = i64::from(boolean(b, locked)?);
                leaf.boot_state = state;
                set_seen(seen, 0)?;
            }
            TAG_OS_PATCH_LEVEL if hardware => {
                let (v, vn) = int_field(b, e.start, e.end, T_INTEGER)?;
                if vn != e.end {
                    return Err(Error::Length);
                }
                leaf.patch_level = v;
                set_seen(seen, 1)?;
            }
            TAG_APPLICATION_ID => {
                let (oct, on) = expect(b, e.start, e.end, UNIVERSAL, false, T_OCTET_STRING)?;
                if on != e.end {
                    return Err(Error::Length);
                }
                application_id(b, oct, leaf)?;
                set_seen(seen, 2)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn set_seen(seen: &mut [bool; 3], i: usize) -> Result<(), Error> {
    let s = seen.get_mut(i).ok_or(Error::Body)?;
    if *s {
        return Err(Error::Body);
    }
    *s = true;
    Ok(())
}

/// AttestationApplicationId ::= SEQUENCE { package_infos SET OF PackageInfo, signature_digests SET OF OCTET STRING }
fn application_id(b: &[u8], oct: Tlv, leaf: &mut Leaf) -> Result<(), Error> {
    let (seq, n) = expect(b, oct.start, oct.end, UNIVERSAL, true, T_SEQUENCE)?;
    if n != oct.end {
        return Err(Error::Length);
    }
    let (pkgs, q) = expect(b, seq.start, seq.end, UNIVERSAL, true, T_SET)?;
    let (digests, q) = expect(b, q, seq.end, UNIVERSAL, true, T_SET)?;
    if q != seq.end {
        return Err(Error::Length);
    }
    let mut p = pkgs.start;
    let mut count = 0i64;
    while p < pkgs.end {
        let (info, n) = expect(b, p, pkgs.end, UNIVERSAL, true, T_SEQUENCE)?;
        p = n;
        let (name, r) = expect(b, info.start, info.end, UNIVERSAL, false, T_OCTET_STRING)?;
        let (version, r) = int_field(b, r, info.end, T_INTEGER)?;
        if r != info.end {
            return Err(Error::Length);
        }
        if count == 0 {
            leaf.pkg_name = span(name);
            leaf.pkg_version = version;
        }
        count = count.checked_add(1).ok_or(Error::Body)?;
    }
    leaf.pkg_count = count;
    let mut p = digests.start;
    let mut d = 0usize;
    while p < digests.end {
        let (dg, n) = expect(b, p, digests.end, UNIVERSAL, false, T_OCTET_STRING)?;
        p = n;
        if dg.len() != 32 {
            return Err(Error::Body);
        }
        *leaf.digests.get_mut(d).ok_or(Error::Body)? = dg.start;
        d = d.checked_add(1).ok_or(Error::Body)?;
    }
    leaf.digest_count = i64::try_from(d).map_err(|_| Error::Body)?;
    Ok(())
}

fn key_description(b: &[u8], oct: Tlv) -> Result<Leaf, Error> {
    let (kd, n) = expect(b, oct.start, oct.end, UNIVERSAL, true, T_SEQUENCE)?;
    if n != oct.end {
        return Err(Error::Length);
    }
    let mut leaf = Leaf {
        patch_level: -1,
        ..Leaf::default()
    };
    let (v, p) = int_field(b, kd.start, kd.end, T_INTEGER)?;
    leaf.att_version = v;
    let (v, p) = int_field(b, p, kd.end, T_ENUMERATED)?;
    leaf.att_security = v;
    let (v, p) = int_field(b, p, kd.end, T_INTEGER)?;
    leaf.km_version = v;
    let (v, p) = int_field(b, p, kd.end, T_ENUMERATED)?;
    leaf.km_security = v;
    let (chal, p) = expect(b, p, kd.end, UNIVERSAL, false, T_OCTET_STRING)?;
    if chal.len() > 128 {
        return Err(Error::Body);
    }
    leaf.challenge = span(chal);
    let (_unique, p) = expect(b, p, kd.end, UNIVERSAL, false, T_OCTET_STRING)?;
    let (sw, p) = expect(b, p, kd.end, UNIVERSAL, true, T_SEQUENCE)?;
    let (hw, p) = expect(b, p, kd.end, UNIVERSAL, true, T_SEQUENCE)?;
    if p != kd.end {
        return Err(Error::Length);
    }
    let mut seen = [false; 3];
    auth_list(b, sw, false, &mut leaf, &mut seen)?;
    auth_list(b, hw, true, &mut leaf, &mut seen)?;
    Ok(leaf)
}

/// Parsed chain as field offsets (JNI array).
pub struct Chain {
    fields: [i64; ATTEST_FIELDS],
}

impl Chain {
    pub fn to_array(&self) -> [i64; ATTEST_FIELDS] {
        self.fields
    }
}

fn pos(x: usize) -> Result<i64, Error> {
    i64::try_from(x).map_err(|_| Error::Length)
}

pub fn parse(b: &[u8]) -> Result<Chain, Error> {
    let mut fields = [0i64; ATTEST_FIELDS];
    let mut p = 0usize;
    let mut leaf = None;
    let mut count = 0usize;
    while p < b.len() {
        let i = count;
        if i >= MAX_CERTS {
            return Err(Error::Length);
        }
        let len = usize::from(u16::from_be_bytes([byte(b, p)?, byte(b, add(p, 1)?)?]));
        p = add(p, 2)?;
        if len == 0 || len > MAX_CERT {
            return Err(Error::Length);
        }
        let end = add(p, len)?;
        if end > b.len() {
            return Err(Error::Length);
        }
        let c = cert(b, p, end)?;
        match (i, c.key_description) {
            (0, Some(kd)) => leaf = Some(key_description(b, kd)?),
            (0, None) => return Err(Error::Kind),
            (_, Some(_)) => return Err(Error::Kind),
            (_, None) => {}
        }
        let base = add(1, i.checked_mul(CERT_FIELDS).ok_or(Error::Length)?)?;
        let vals = [
            c.tbs.0,
            c.tbs.1,
            0,
            c.sig.0,
            c.sig.1,
            c.spki.0,
            c.spki.1,
            c.serial.0,
            c.serial.1,
            c.issuer.0,
            c.issuer.1,
            c.subject.0,
            c.subject.1,
        ];
        for (k, v) in vals.iter().enumerate() {
            *fields.get_mut(add(base, k)?).ok_or(Error::Length)? =
                if k == 2 { c.sig_alg } else { pos(*v)? };
        }
        p = end;
        count = add(count, 1)?;
    }
    if count < MIN_CERTS {
        return Err(Error::Length);
    }
    *fields.get_mut(0).ok_or(Error::Length)? = pos(count)?;
    let l = leaf.ok_or(Error::Kind)?;
    let base = 1 + MAX_CERTS * CERT_FIELDS;
    let vals = [
        l.att_version,
        l.att_security,
        l.km_version,
        l.km_security,
        pos(l.challenge.0)?,
        pos(l.challenge.1)?,
        pos(l.boot_key.0)?,
        pos(l.boot_key.1)?,
        l.device_locked,
        l.boot_state,
        l.patch_level,
        l.pkg_count,
        pos(l.pkg_name.0)?,
        pos(l.pkg_name.1)?,
        l.pkg_version,
        l.digest_count,
        pos(l.digests[0])?,
        pos(l.digests[1])?,
        pos(l.digests[2])?,
        pos(l.digests[3])?,
    ];
    for (k, v) in vals.iter().enumerate() {
        *fields.get_mut(add(base, k)?).ok_or(Error::Length)? = *v;
    }
    Ok(Chain { fields })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "../../core-identity/src/test/resources/attestation/google/";

    fn chain(dir: &str) -> Vec<Vec<u8>> {
        (0..4)
            .map(|i| std::fs::read(format!("{DIR}{dir}/cert{i}.der")).unwrap())
            .collect()
    }

    fn pack(certs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in certs {
            out.extend_from_slice(&(c.len() as u16).to_be_bytes());
            out.extend_from_slice(c);
        }
        out
    }

    const L: usize = 1 + MAX_CERTS * CERT_FIELDS;

    #[test]
    fn google_strongbox_ec_chain() {
        let input = pack(&chain("algorithm_EC_SecurityLevel_StrongBox"));
        let f = parse(&input).unwrap().to_array();
        assert_eq!(f[0], 4);
        assert_eq!(f[3], SIG_ECDSA_SHA256); // leaf (signer EC)
        assert_eq!(f[1 + 2 * CERT_FIELDS + 2], SIG_RSA_SHA256);
        assert_eq!(&f[L..L + 4], &[3, 2, 4, 2]); // versions and StrongBox
        let (co, cl) = (f[L + 4] as usize, f[L + 5] as usize);
        assert_eq!(&input[co..co + cl], b"abc");
        let (ko, kl) = (f[L + 6] as usize, f[L + 7] as usize);
        assert_eq!(&input[ko..ko + kl], &[0u8; 32]);
        assert_eq!(f[L + 8], 0); // deviceLocked false
        assert_eq!(f[L + 9], 2); // Unverified
        assert_eq!(f[L + 10], 201907);
        assert_eq!(f[L + 11], 13); // packages
        let (po, pl) = (f[L + 12] as usize, f[L + 13] as usize);
        assert_eq!(&input[po..po + pl], b"android");
        assert_eq!(f[L + 15], 1);
        // tbs and spki are whole TLVs.
        let (to, tl) = (f[1] as usize, f[2] as usize);
        assert_eq!(input[to], 0x30);
        assert!(to + tl <= input.len());
        assert_eq!(input[f[6] as usize], 0x30);
    }

    #[test]
    fn all_google_vectors_parse_with_expected_levels() {
        for (d, lvl) in [
            ("algorithm_EC_SecurityLevel_StrongBox", 2),
            ("algorithm_EC_SecurityLevel_TEE", 1),
            ("algorithm_RSA_SecurityLevel_StrongBox", 2),
            ("algorithm_RSA_SecurityLevel_TEE", 1),
        ] {
            let f = parse(&pack(&chain(d))).unwrap().to_array();
            assert_eq!(f[L + 1], lvl, "{d}");
        }
    }

    #[test]
    fn count_and_framing_are_checked() {
        let c = chain("algorithm_EC_SecurityLevel_StrongBox");
        assert_eq!(parse(&pack(&c[..1])).err(), Some(Error::Length));
        // Leaf + six intermediates: the 7th exceeds the limit.
        let seven: Vec<Vec<u8>> = (0..7)
            .map(|i| if i == 0 { c[0].clone() } else { c[1].clone() })
            .collect();
        assert_eq!(parse(&pack(&seven)).err(), Some(Error::Length));
        let mut extra = pack(&c);
        extra.extend_from_slice(&[0, 0]);
        assert_eq!(parse(&extra).err(), Some(Error::Length));
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn attestation_extension_only_in_leaf() {
        let mut c = chain("algorithm_EC_SecurityLevel_StrongBox");
        c.swap(0, 1);
        assert_eq!(parse(&pack(&c)).err(), Some(Error::Kind));
        let c = chain("algorithm_EC_SecurityLevel_StrongBox");
        assert_eq!(parse(&pack(&c[1..])).err(), Some(Error::Kind)); // leaf missing
    }

    #[test]
    fn every_truncation_fails_and_never_panics() {
        let input = pack(&chain("algorithm_RSA_SecurityLevel_StrongBox"));
        // A chain cut at a certificate boundary (≥ 2 certs) is a structurally valid shorter chain; it is rejected
        // only by the main process check (root). Every other cut is an error.
        let mut bounds = Vec::new();
        let mut p = 0;
        while p < input.len() {
            p += 2 + usize::from(u16::from_be_bytes([input[p], input[p + 1]]));
            bounds.push(p);
        }
        for n in 0..input.len() {
            let r = parse(&input[..n]);
            if bounds.iter().skip(1).any(|&b| b == n) {
                assert!(r.is_ok(), "limit {n}");
            } else {
                assert!(r.is_err(), "katkaisu {n}");
            }
        }
    }

    #[test]
    fn bit_flips_never_panic() {
        let input = pack(&chain("algorithm_EC_SecurityLevel_StrongBox"));
        for i in 0..input.len() {
            for bit in [0x01u8, 0x80] {
                let mut m = input.clone();
                m[i] ^= bit;
                let _ = parse(&m);
            }
        }
    }

    #[test]
    fn strict_der_lengths() {
        // Indefinite, non-minimal and too long length.
        assert!(tlv(&[0x30, 0x80, 0, 0], 0, 4).is_err());
        assert!(tlv(&[0x04, 0x81, 0x01, 0xAA], 0, 4).is_err());
        assert!(tlv(&[0x04, 0x82, 0x00, 0x80], 0, 4).is_err());
        assert!(tlv(&[0x04, 0x85, 1, 1, 1, 1, 1], 0, 7).is_err());
        assert!(tlv(&[0x04, 0x02, 0xAA], 0, 3).is_err()); // beyond the parent
        assert!(tlv(&[0x04, 0x01, 0xAA], 0, 3).is_ok());
        // Multi-byte tag: [704] = BF 85 40.
        let (t, _) = tlv(&[0xBF, 0x85, 0x40, 0x00], 0, 4).unwrap();
        assert!(t.is(CONTEXT, true, 704));
        assert!(tlv(&[0xBF, 0x80, 0x01, 0x00], 0, 4).is_err()); // not minimal
        assert!(tlv(&[0xBF, 0x1E, 0x00], 0, 3).is_err()); // < 31 in the long form
    }

    #[test]
    fn integers_and_booleans() {
        let t = |b: &[u8]| Tlv {
            class: 0,
            constructed: false,
            tag: 2,
            start: 0,
            end: b.len(),
        };
        assert_eq!(uint(&[0x7F], t(&[0x7F])), Ok(127));
        assert_eq!(uint(&[0x00, 0x80], t(&[0x00, 0x80])), Ok(128));
        assert!(uint(&[0x80], t(&[0x80])).is_err()); // negative
        assert!(uint(&[0x00, 0x7F], t(&[0x00, 0x7F])).is_err()); // not minimal
        assert!(uint(&[], t(&[])).is_err());
        assert!(uint(&[1; 9], t(&[1; 9])).is_err());
        assert_eq!(boolean(&[0xFF], t(&[0xFF])), Ok(true));
        assert!(boolean(&[0x01], t(&[0x01])).is_err());
    }
}
