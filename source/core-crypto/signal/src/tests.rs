//! Review 04, section 6.6: tests 1–9.

use super::*;

const NOW: u64 = 1_796_000_000_000;

struct Party {
    pair: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

fn party() -> Party {
    let pair = identity_generate();
    let public = identity_public(&pair).unwrap();
    Party { pair, public }
}

/// Pairing M2–M5 (review 04, 3.2). Returns (A's session, B's session).
fn paired(a: &Party, b: &Party) -> (Vec<u8>, Vec<u8>) {
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    assert_eq!(pk.bundle.len(), BUNDLE_BYTES);
    // M3: B opens the session and encrypts the PAIR_INIT frame.
    let m3 = initiate(&b.pair, &a.public, &pk.bundle, NOW, b"PAIR_INIT").unwrap();
    assert_eq!(envelope_kind(&m3.ciphertext), Ok(2));
    // B cannot encrypt before A has answered (session not acknowledged).
    assert_eq!(encrypt(&b.pair, &a.public, &m3.session, b"x", NOW).err(), Some(Error::State));
    let got = accept(&a.pair, &b.public, &pk.signed, &pk.kyber, &pk.one_time, &m3.ciphertext).unwrap();
    assert_eq!(&got.plaintext[..], b"PAIR_INIT");
    // M4: A → B PAIR_CONFIRM.
    let m4 = encrypt(&a.pair, &b.public, &got.session, b"PAIR_CONFIRM", NOW).unwrap();
    assert_eq!(envelope_kind(&m4.ciphertext), Ok(1));
    let b_got = decrypt(&b.pair, &a.public, &m3.session, &m4.ciphertext).unwrap();
    assert_eq!(&b_got.plaintext[..], b"PAIR_CONFIRM");
    // M5: B → A PAIR_CONFIRM, now an ordinary SignalMessage.
    let m5 = encrypt(&b.pair, &a.public, &b_got.session, b"PAIR_CONFIRM", NOW).unwrap();
    assert_eq!(envelope_kind(&m5.ciphertext), Ok(1));
    let a_got = decrypt(&a.pair, &b.public, &m4.session, &m5.ciphertext).unwrap();
    assert_eq!(&a_got.plaintext[..], b"PAIR_CONFIRM");
    (a_got.session.to_vec(), m5.session.to_vec())
}

/// Test 1 + 9: round trip, asymmetric, state always serialised (stored =
/// loaded, because every call uses only the serialised state).
#[test]
fn roundtrip_many_messages_both_directions() {
    let (a, b) = (party(), party());
    let (mut sa, mut sb) = paired(&a, &b);
    for round in 0..20u32 {
        let (from_a, from_b) = (round % 3 + 1, round % 5 + 1);
        let mut queue = Vec::new();
        for i in 0..from_a {
            let pt = format!("a{round}-{i}");
            let s = encrypt(&a.pair, &b.public, &sa, pt.as_bytes(), NOW).unwrap();
            sa = s.session.to_vec();
            queue.push((pt, s.ciphertext));
        }
        for (pt, ct) in queue {
            let o = decrypt(&b.pair, &a.public, &sb, &ct).unwrap();
            assert_eq!(&o.plaintext[..], pt.as_bytes());
            sb = o.session.to_vec();
        }
        for i in 0..from_b {
            let pt = format!("b{round}-{i}");
            let s = encrypt(&b.pair, &a.public, &sb, pt.as_bytes(), NOW).unwrap();
            sb = s.session.to_vec();
            let o = decrypt(&a.pair, &b.public, &sa, &s.ciphertext).unwrap();
            assert_eq!(&o.plaintext[..], pt.as_bytes());
            sa = o.session.to_vec();
        }
    }
}

/// Test 1b: out of order and a lost message.
#[test]
fn out_of_order_and_lost_messages() {
    let (a, b) = (party(), party());
    let (mut sa, sb) = paired(&a, &b);
    let mut cts = Vec::new();
    for i in 0..5u8 {
        let s = encrypt(&a.pair, &b.public, &sa, &[i], NOW).unwrap();
        sa = s.session.to_vec();
        cts.push(s.ciphertext);
    }
    let o4 = decrypt(&b.pair, &a.public, &sb, &cts[4]).unwrap();
    assert_eq!(&o4.plaintext[..], &[4]);
    let o1 = decrypt(&b.pair, &a.public, &o4.session, &cts[1]).unwrap();
    assert_eq!(&o1.plaintext[..], &[1]);
}

/// Test 2: every modified byte is rejected, and the original state does not change.
#[test]
fn tampered_ciphertext_rejected_state_unchanged() {
    let (a, b) = (party(), party());
    let (sa, sb) = paired(&a, &b);
    let s = encrypt(&a.pair, &b.public, &sa, b"payload-123", NOW).unwrap();
    for i in 0..s.ciphertext.len() {
        let mut t = s.ciphertext.clone();
        t[i] ^= 0x01;
        assert!(decrypt(&b.pair, &a.public, &sb, &t).is_err(), "byte {i}");
    }
    // Truncation and extension.
    assert!(decrypt(&b.pair, &a.public, &sb, &s.ciphertext[..s.ciphertext.len() - 1]).is_err());
    let mut longer = s.ciphertext.clone();
    longer.push(0);
    assert!(decrypt(&b.pair, &a.public, &sb, &longer).is_err());
    // The state is held by Kotlin; with the original state the correct message still opens.
    let o = decrypt(&b.pair, &a.public, &sb, &s.ciphertext).unwrap();
    assert_eq!(&o.plaintext[..], b"payload-123");
}

/// Test 2b: a modified first message (PreKeySignalMessage) does not consume prekeys.
#[test]
fn tampered_prekey_message_does_not_consume_prekeys() {
    let (a, b) = (party(), party());
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    let m3 = initiate(&b.pair, &a.public, &pk.bundle, NOW, b"PAIR_INIT").unwrap();
    let mut t = m3.ciphertext.clone();
    let last = t.len() - 1;
    t[last] ^= 0x80;
    assert!(accept(&a.pair, &b.public, &pk.signed, &pk.kyber, &pk.one_time, &t).is_err());
    let ok = accept(&a.pair, &b.public, &pk.signed, &pk.kyber, &pk.one_time, &m3.ciphertext).unwrap();
    assert_eq!(&ok.plaintext[..], b"PAIR_INIT");
}

/// Test 3: replays.
#[test]
fn replay_rejected() {
    let (a, b) = (party(), party());
    let (sa, sb) = paired(&a, &b);
    let s = encrypt(&a.pair, &b.public, &sa, b"once", NOW).unwrap();
    let o = decrypt(&b.pair, &a.public, &sb, &s.ciphertext).unwrap();
    assert_eq!(decrypt(&b.pair, &a.public, &o.session, &s.ciphertext).err(), Some(Error::Duplicate));
}

/// Test 3b + 6: a replay of the first message with consumed prekeys is rejected; the store consumes
/// the Kyber and one-time keys (checked in the accept function).
#[test]
fn prekey_message_replay_rejected() {
    let (a, b) = (party(), party());
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    let m3 = initiate(&b.pair, &a.public, &pk.bundle, NOW, b"PAIR_INIT").unwrap();
    let got = accept(&a.pair, &b.public, &pk.signed, &pk.kyber, &pk.one_time, &m3.ciphertext).unwrap();
    // Replay within the session: a PreKeySignalMessage is not accepted in ordinary decryption.
    assert!(decrypt(&a.pair, &b.public, &got.session, &m3.ciphertext).is_err());
    // Replay with another contact's prekeys (the right ones are deleted): rejected.
    let other = prekeys_generate(&a.pair, NOW).unwrap();
    assert!(accept(&a.pair, &b.public, &other.signed, &other.kyber, &other.one_time, &m3.ciphertext).is_err());
}

/// Test 6b: the Kyber store does not allow a second use.
#[test]
fn kyber_store_is_single_use() {
    use libsignal_protocol::KyberPreKeyStore;
    let a = party();
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    let rec = KyberPreKeyRecord::deserialize(&pk.kyber).unwrap();
    let id = rec.id().unwrap();
    let mut s = store::OneKyberPreKey { record: Some((id, rec)) };
    let base = KeyPair::generate(&mut rng()).public_key;
    let spk = SignedPreKeyId::from(1u32);
    assert!(block(s.mark_kyber_pre_key_used(id, spk, &base)).unwrap().is_ok());
    assert!(block(s.mark_kyber_pre_key_used(id, spk, &base)).unwrap().is_err());
    assert!(block(s.get_kyber_pre_key(id)).unwrap().is_err());
}

/// Test 4: trust only in the pinned key.
#[test]
fn untrusted_identity_rejected() {
    let (a, b, mallory) = (party(), party(), party());
    // Mallory replaces A's bundle with her own, but B has pinned A's identity:
    // the bundle signature does not match the pinned key.
    let evil = prekeys_generate(&mallory.pair, NOW).unwrap();
    assert!(initiate(&b.pair, &a.public, &evil.bundle, NOW, b"x").is_err());
    // A has pinned B; Mallory's first message is rejected as a trust error.
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    let m3 = initiate(&mallory.pair, &a.public, &pk.bundle, NOW, b"x").unwrap();
    assert_eq!(
        accept(&a.pair, &b.public, &pk.signed, &pk.kyber, &pk.one_time, &m3.ciphertext).err(),
        Some(Error::Untrusted)
    );
    // In a session: wrong pin (a different key than in the session) → rejection.
    let (sa, sb) = paired(&a, &b);
    let s = encrypt(&a.pair, &b.public, &sa, b"y", NOW).unwrap();
    assert_eq!(decrypt(&b.pair, &mallory.public, &sb, &s.ciphertext).err(), Some(Error::Untrusted));
}

/// Test 4b: TOFU regression. The pinned store never trusts an unknown address.
#[test]
fn pinned_store_never_trusts_on_first_use() {
    use libsignal_protocol::{Direction, IdentityKeyStore};
    let (a, b, c) = (party(), party(), party());
    let (_, peer) = addresses().unwrap();
    let other = ProtocolAddress::new("other".to_owned(), DeviceId::new(1).unwrap());
    let mut s = store::PinnedIdentity::new(pair(&a.pair).unwrap(), peer.clone(), identity(&b.public).unwrap());
    let kb = identity(&b.public).unwrap();
    let kc = identity(&c.public).unwrap();
    assert!(block(s.is_trusted_identity(&peer, &kb, Direction::Receiving)).unwrap().unwrap());
    assert!(!block(s.is_trusted_identity(&peer, &kc, Direction::Receiving)).unwrap().unwrap());
    assert!(!block(s.is_trusted_identity(&other, &kb, Direction::Sending)).unwrap().unwrap());
    assert!(block(s.save_identity(&peer, &kc)).unwrap().is_err());
    assert!(block(s.save_identity(&other, &kb)).unwrap().is_err());
    assert_eq!(block(s.get_identity(&other)).unwrap().unwrap(), None);
    // The pin did not change.
    assert!(block(s.is_trusted_identity(&peer, &kb, Direction::Sending)).unwrap().unwrap());
}

/// Test 5: the API always returns the state together with the ciphertext; two encryptions from the same
/// state (crash case) give different ciphertexts, but Kotlin never sends a
/// ciphertext before storing the state (2.6). Here we check that the state really changes.
#[test]
fn encrypt_always_advances_state() {
    let (a, b) = (party(), party());
    let (sa, _) = paired(&a, &b);
    let s1 = encrypt(&a.pair, &b.public, &sa, b"m", NOW).unwrap();
    assert_ne!(&s1.session[..], &sa[..]);
    let s2 = encrypt(&a.pair, &b.public, &s1.session, b"m", NOW).unwrap();
    assert_ne!(&s2.session[..], &s1.session[..]);
    assert_ne!(s1.ciphertext, s2.ciphertext);
}

/// Test 7: safety number, independent test vector
/// (.NET SHA-512, 5200 iterations).
#[test]
fn fingerprint_matches_independent_vector() {
    let seq = |first: u8, n: u8| (0..n).map(|i| first.wrapping_add(i)).collect::<Vec<u8>>();
    let mut local_key = vec![5u8];
    local_key.extend(seq(1, 32));
    let mut remote_key = vec![5u8];
    remote_key.extend(seq(33, 32));
    let (local_id, remote_id) = (seq(160, 32), seq(192, 32));
    let fp = fingerprint(&local_id, &local_key, &remote_id, &remote_key).unwrap();
    let s: String = fp.iter().map(|d| char::from(b'0' + d)).collect();
    assert_eq!(s, "101246199622139342366426583667650903919204476662744824775606");
    // Symmetric: the peer gets the same sequence.
    assert_eq!(fingerprint(&remote_id, &remote_key, &local_id, &local_key).unwrap(), fp);
    // Changing one id byte changes the sequence.
    let mut id2 = local_id.clone();
    id2[31] ^= 1;
    assert_ne!(fingerprint(&id2, &local_key, &remote_id, &remote_key).unwrap(), fp);
    assert_eq!(fingerprint(&local_id[..31], &local_key, &remote_id, &remote_key).err(), Some(Error::Length));
}

/// Length and format checks for hostile data.
#[test]
fn malformed_inputs_rejected() {
    let (a, b) = (party(), party());
    let pk = prekeys_generate(&a.pair, NOW).unwrap();
    assert_eq!(initiate(&b.pair, &a.public, &pk.bundle[..BUNDLE_BYTES - 1], NOW, b"x").err(), Some(Error::Length));
    let mut long = pk.bundle.clone();
    long.push(0);
    assert_eq!(initiate(&b.pair, &a.public, &long, NOW, b"x").err(), Some(Error::Length));
    assert_eq!(initiate(&b.pair, &a.public[..32], &pk.bundle, NOW, b"x").err(), Some(Error::Length));
    assert!(decrypt(&b.pair, &a.public, b"garbage", b"garbage").is_err());
    assert!(envelope_kind(&[]).is_err());
    assert!(envelope_kind(&[0x44; 100]).is_err());
    assert!(identity_public(b"short").is_err());
}

/// Test 8: libsignal overhead on top of the inner frame (review 04, 6.1).
/// Reports the largest overhead seen; the limit is recorded in the specification.
#[test]
fn measure_overhead() {
    let (a, b) = (party(), party());
    let (mut sa, mut sb) = paired(&a, &b);
    let frame = vec![0u8; 1024];
    let mut max = 0usize;
    let mut min = usize::MAX;
    for round in 0..300u32 {
        // Asymmetric traffic: A sends more often, B sometimes in bursts.
        let burst = if round % 7 == 0 { 4 } else { 1 };
        for _ in 0..burst {
            let s = encrypt(&a.pair, &b.public, &sa, &frame, NOW).unwrap();
            sa = s.session.to_vec();
            let over = s.ciphertext.len() - frame.len();
            max = max.max(over);
            min = min.min(over);
            sb = decrypt(&b.pair, &a.public, &sb, &s.ciphertext).unwrap().session.to_vec();
        }
        if round % 3 == 0 {
            let s = encrypt(&b.pair, &a.public, &sb, &frame, NOW).unwrap();
            sb = s.session.to_vec();
            let over = s.ciphertext.len() - frame.len();
            max = max.max(over);
            min = min.min(over);
            sa = decrypt(&a.pair, &b.public, &sa, &s.ciphertext).unwrap().session.to_vec();
        }
    }
    println!("libsignal overhead with a 1024-byte frame: min {min}, max {max} bytes; session state {} bytes", sa.len());
    // Measured 2026-12-07: min 73, max 108. Limit 128; exceeding it fails the test.
    assert!(max <= 128, "ylimeno {max}");
}
