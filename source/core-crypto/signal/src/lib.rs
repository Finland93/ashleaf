//! Stateless binding to libsignal-protocol (review 04).
//!
//! No cryptographic primitives or protocol are implemented here (rule 1): every
//! computation is libsignal's. Our code builds the stores for one call, checks
//! lengths, assembles the prekey bundle in a fixed format and returns errors as values.
//!
//! State (session, prekeys) moves between Kotlin and Rust as libsignal's own
//! serialisations; nothing stays in Rust between calls (review 04, 2.4).
//!
//! No logger is installed for libsignal's `log` calls (rule 3): they print nowhere.

#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

mod jni;
mod store;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use libsignal_protocol::{
    kem, message_decrypt_prekey, message_decrypt_signal, message_encrypt, process_prekey_bundle,
    CiphertextMessage, DeviceId, Fingerprint, GenericSignedPreKey, IdentityKey, IdentityKeyPair,
    KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle, PreKeyId, PreKeyRecord,
    PreKeySignalMessage, ProtocolAddress, PublicKey, SessionRecord, SignalMessage,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, Timestamp,
};
use rand::rngs::OsRng;
use rand::{RngCore, TryRngCore};
use zeroize::Zeroizing;

use store::{OneKyberPreKey, OneSession, OneSignedPreKey, OneTimePreKey, PinnedIdentity};

/// Not used for anything (one device, rule 6), but libsignal requires a value.
pub(crate) const REGISTRATION_ID: u32 = 1;
const DEVICE: u8 = 1;
/// The addresses are constants: every call concerns one contact only, and addresses
/// never leave the device. No pseudonyms and no onion addresses (rules 3 and 9).
const SELF_NAME: &str = "self";
const PEER_NAME: &str = "peer";

/// `IdentityKey::serialize`: type byte 0x05 + 32 bytes.
pub const IDENTITY_PUBLIC_BYTES: usize = 33;
const EC_SIG_BYTES: usize = 64;
const KYBER1024_PUBLIC_BYTES: usize = 1569;
/// Prekey bundle in the pairing body (review 04, 3.1):
/// spk_id(4) ‖ spk(33) ‖ spk_sig(64) ‖ kyber_id(4) ‖ kyber(1569) ‖ kyber_sig(64) ‖ otk_id(4) ‖ otk(33)
pub const BUNDLE_BYTES: usize = 4 + 33 + EC_SIG_BYTES + 4 + KYBER1024_PUBLIC_BYTES + EC_SIG_BYTES + 4 + 33;
/// Safety number identifier: SHA-256 (review 04, section 4); computed in Kotlin.
pub const FINGERPRINT_ID_BYTES: usize = 32;
pub const FINGERPRINT_DIGITS: usize = 60;
const FINGERPRINT_VERSION: u32 = 2;
const FINGERPRINT_ITERATIONS: u32 = 5200;
/// Prekey identifiers are 24-bit (as in Signal); the value has no meaning.
const ID_MASK: u32 = 0x00FF_FFFF;

/// Errors. The JNI codes are negative and match Kotlin `NativeSignal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input length is wrong.
    Length,
    /// Input does not parse (key, message, record).
    Malformed,
    /// The peer identity is not the pinned key.
    Untrusted,
    /// The message has already been decrypted (replay).
    Duplicate,
    /// Authentication or decryption failed (modified message, wrong key).
    Invalid,
    /// Wrong state: session missing, prekey used, session not yet acknowledged.
    State,
    /// Internal error (should not happen).
    Internal,
}

impl Error {
    pub const fn jni_code(self) -> i32 {
        match self {
            Error::Length => -2,
            Error::Malformed => -10,
            Error::Untrusted => -11,
            Error::Duplicate => -12,
            Error::Invalid => -13,
            Error::State => -14,
            Error::Internal => -15,
        }
    }
}

/// SECURITY-REVIEW: error classes. `Untrusted` triggers the contact-failure handling, `Duplicate`
/// is a silent rejection, the others are shown to the user (rule 19).
fn map(e: SignalProtocolError) -> Error {
    use SignalProtocolError as E;
    match e {
        E::UntrustedIdentity(_) => Error::Untrusted,
        E::DuplicatedMessage(..) => Error::Duplicate,
        E::InvalidPreKeyId
        | E::InvalidSignedPreKeyId
        | E::InvalidKyberPreKeyId
        | E::SessionNotFound(_)
        | E::InvalidState(..)
        | E::InvalidSessionStructure(_) => Error::State,
        E::InvalidProtobufEncoding
        | E::CiphertextMessageTooShort(_)
        | E::LegacyCiphertextVersion(_)
        | E::UnrecognizedCiphertextVersion(_)
        | E::UnrecognizedMessageVersion(_)
        | E::NoKeyTypeIdentifier
        | E::BadKeyType(_)
        | E::BadKeyLength(..)
        | E::BadKEMKeyType(_)
        | E::WrongKEMKeyType(..)
        | E::BadKEMKeyLength(..)
        | E::BadKEMCiphertextLength(..) => Error::Malformed,
        _ => Error::Invalid,
    }
}

/// Runs a libsignal async function. Our stores answer immediately, so one `poll` is enough;
/// `Pending` would be a programming error (no loop, no thread).
fn block<T>(f: impl Future<Output = T>) -> Result<T, Error> {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Ok(v),
        Poll::Pending => Err(Error::Internal),
    }
}

/// Operating system randomness (getrandom; on Android `getrandom(2)`). No generator of our own.
fn rng() -> impl rand::CryptoRng {
    OsRng.unwrap_err()
}

fn addresses() -> Result<(ProtocolAddress, ProtocolAddress), Error> {
    let d = DeviceId::new(DEVICE).map_err(|_| Error::Internal)?;
    Ok((ProtocolAddress::new(SELF_NAME.to_owned(), d), ProtocolAddress::new(PEER_NAME.to_owned(), d)))
}

fn time(now_ms: u64) -> Result<SystemTime, Error> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(now_ms)).ok_or(Error::Length)
}

fn pair(bytes: &[u8]) -> Result<IdentityKeyPair, Error> {
    IdentityKeyPair::try_from(bytes).map_err(|_| Error::Malformed)
}

fn identity(bytes: &[u8]) -> Result<IdentityKey, Error> {
    if bytes.len() != IDENTITY_PUBLIC_BYTES {
        return Err(Error::Length);
    }
    IdentityKey::decode(bytes).map_err(|_| Error::Malformed)
}

fn session(bytes: &[u8]) -> Result<SessionRecord, Error> {
    SessionRecord::deserialize(bytes).map_err(|_| Error::Malformed)
}

fn secret(v: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(v)
}

/// New libsignal identity (first start). Returns `IdentityKeyPair::serialize`.
pub fn identity_generate() -> Zeroizing<Vec<u8>> {
    secret(IdentityKeyPair::generate(&mut rng()).serialize().into_vec())
}

/// Public key of the identity (33 bytes) for the pairing body.
pub fn identity_public(pair_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(pair(pair_bytes)?.identity_key().serialize().into_vec())
}

/// Prekeys of role A for one contact (review 04, 2.3).
pub struct Prekeys {
    /// Public bundle for the pairing body (`BUNDLE_BYTES`).
    pub bundle: Vec<u8>,
    pub signed: Zeroizing<Vec<u8>>,
    pub kyber: Zeroizing<Vec<u8>>,
    pub one_time: Zeroizing<Vec<u8>>,
}

/// SECURITY-REVIEW: prekeys are signed with the libsignal identity (libsignal verifies them
/// at the receiver); the whole bundle is also under the pairing auth_A.
pub fn prekeys_generate(pair_bytes: &[u8], now_ms: u64) -> Result<Prekeys, Error> {
    let own = pair(pair_bytes)?;
    let mut r = rng();
    let spk_id = r.next_u32() & ID_MASK;
    let kyber_id = r.next_u32() & ID_MASK;
    let otk_id = r.next_u32() & ID_MASK;

    let spk = KeyPair::generate(&mut r);
    let spk_public = spk.public_key.serialize();
    let spk_sig = own.private_key().calculate_signature(&spk_public, &mut r).map_err(|_| Error::Internal)?;
    let signed = SignedPreKeyRecord::new(
        SignedPreKeyId::from(spk_id),
        Timestamp::from_epoch_millis(now_ms),
        &spk,
        &spk_sig,
    );
    let kyber = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, KyberPreKeyId::from(kyber_id), own.private_key())
        .map_err(map)?;
    let otk = KeyPair::generate(&mut r);
    let one_time = PreKeyRecord::new(PreKeyId::from(otk_id), &otk);

    let kyber_public = kyber.public_key().map_err(map)?.serialize();
    let kyber_sig = kyber.signature().map_err(map)?;
    let otk_public = otk.public_key.serialize();
    if spk_public.len() != IDENTITY_PUBLIC_BYTES
        || spk_sig.len() != EC_SIG_BYTES
        || kyber_public.len() != KYBER1024_PUBLIC_BYTES
        || kyber_sig.len() != EC_SIG_BYTES
        || otk_public.len() != IDENTITY_PUBLIC_BYTES
    {
        return Err(Error::Internal);
    }
    let mut bundle = Vec::with_capacity(BUNDLE_BYTES);
    bundle.extend_from_slice(&spk_id.to_be_bytes());
    bundle.extend_from_slice(&spk_public);
    bundle.extend_from_slice(&spk_sig);
    bundle.extend_from_slice(&kyber_id.to_be_bytes());
    bundle.extend_from_slice(&kyber_public);
    bundle.extend_from_slice(&kyber_sig);
    bundle.extend_from_slice(&otk_id.to_be_bytes());
    bundle.extend_from_slice(&otk_public);
    if bundle.len() != BUNDLE_BYTES {
        return Err(Error::Internal);
    }
    Ok(Prekeys {
        bundle,
        signed: secret(signed.serialize().map_err(map)?),
        kyber: secret(kyber.serialize().map_err(map)?),
        one_time: secret(one_time.serialize().map_err(map)?),
    })
}

/// Reader for a fixed-size bundle. The length is checked before use.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Length);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| Error::Length)?;
        Ok(u32::from_be_bytes(b))
    }
}

/// SECURITY-REVIEW: the peer's bundle is hostile data; the length is checked exactly
/// before parsing and the keys are parsed by libsignal.
fn parse_bundle(bytes: &[u8], peer: IdentityKey) -> Result<PreKeyBundle, Error> {
    if bytes.len() != BUNDLE_BYTES {
        return Err(Error::Length);
    }
    let mut r = Reader(bytes);
    let spk_id = r.u32()?;
    let spk = PublicKey::deserialize(r.take(IDENTITY_PUBLIC_BYTES)?).map_err(|_| Error::Malformed)?;
    let spk_sig = r.take(EC_SIG_BYTES)?.to_vec();
    let kyber_id = r.u32()?;
    let kyber = kem::PublicKey::deserialize(r.take(KYBER1024_PUBLIC_BYTES)?).map_err(|_| Error::Malformed)?;
    let kyber_sig = r.take(EC_SIG_BYTES)?.to_vec();
    let otk_id = r.u32()?;
    let otk = PublicKey::deserialize(r.take(IDENTITY_PUBLIC_BYTES)?).map_err(|_| Error::Malformed)?;
    if !r.0.is_empty() {
        return Err(Error::Length);
    }
    PreKeyBundle::new(
        REGISTRATION_ID,
        DeviceId::new(DEVICE).map_err(|_| Error::Internal)?,
        Some((PreKeyId::from(otk_id), otk)),
        SignedPreKeyId::from(spk_id),
        spk,
        spk_sig,
        KyberPreKeyId::from(kyber_id),
        kyber,
        kyber_sig,
        peer,
    )
    .map_err(map)
}

/// Encryption result: new session state and ciphertext. Kotlin stores the state and the ciphertext
/// in the same transaction before sending (review 04, 2.6).
pub struct Sealed {
    pub session: Zeroizing<Vec<u8>>,
    pub ciphertext: Vec<u8>,
}

/// Decryption result: new session state and plaintext (inner frame).
pub struct Opened {
    pub session: Zeroizing<Vec<u8>>,
    pub plaintext: Zeroizing<Vec<u8>>,
}

fn record_of(s: OneSession) -> Result<Zeroizing<Vec<u8>>, Error> {
    let rec = s.record.ok_or(Error::Internal)?;
    Ok(secret(rec.serialize().map_err(map)?))
}

/// Role B, M3 (review 04, 3.2): opens the session from A's bundle and encrypts the PAIR_INIT frame.
/// Called only after auth_A has been verified. `peer` is the identity pinned in body_A.
pub fn initiate(pair_bytes: &[u8], peer: &[u8], bundle: &[u8], now_ms: u64, plaintext: &[u8]) -> Result<Sealed, Error> {
    let own = pair(pair_bytes)?;
    let peer_key = identity(peer)?;
    let bundle = parse_bundle(bundle, peer_key)?;
    let (me, them) = addresses()?;
    let now = time(now_ms)?;
    let mut ids = PinnedIdentity::new(own, them.clone(), peer_key);
    let mut sessions = OneSession::new(them.clone(), None);
    let mut r = rng();
    block(process_prekey_bundle(&them, &me, &mut sessions, &mut ids, &bundle, now, &mut r))?.map_err(map)?;
    let msg = block(message_encrypt(plaintext, &them, &me, &mut sessions, &mut ids, now, &mut r))?.map_err(map)?;
    let ciphertext = match msg {
        CiphertextMessage::PreKeySignalMessage(m) => m.serialized().to_vec(),
        _ => return Err(Error::Internal),
    };
    Ok(Sealed { session: record_of(sessions)?, ciphertext })
}

/// Role A, receiving M3: decrypts B's PreKeySignalMessage with this contact's prekeys.
/// Called only after auth_B has been verified. On success Kotlin deletes all
/// three prekeys (the Kyber and one-time keys are already consumed here).
pub fn accept(
    pair_bytes: &[u8],
    peer: &[u8],
    signed: &[u8],
    kyber: &[u8],
    one_time: &[u8],
    ciphertext: &[u8],
) -> Result<Opened, Error> {
    let own = pair(pair_bytes)?;
    let peer_key = identity(peer)?;
    let msg = PreKeySignalMessage::try_from(ciphertext).map_err(map)?;
    let signed = SignedPreKeyRecord::deserialize(signed).map_err(|_| Error::Malformed)?;
    let kyber = KyberPreKeyRecord::deserialize(kyber).map_err(|_| Error::Malformed)?;
    let one_time = PreKeyRecord::deserialize(one_time).map_err(|_| Error::Malformed)?;
    let (me, them) = addresses()?;
    let mut ids = PinnedIdentity::new(own, them.clone(), peer_key);
    let mut sessions = OneSession::new(them.clone(), None);
    let mut otks = OneTimePreKey { record: Some((one_time.id().map_err(map)?, one_time)) };
    let spks = OneSignedPreKey { record: Some((signed.id().map_err(map)?, signed)) };
    let mut kybers = OneKyberPreKey { record: Some((kyber.id().map_err(map)?, kyber)) };
    let mut r = rng();
    let out = block(message_decrypt_prekey(
        &msg, &them, &me, &mut sessions, &mut ids, &mut otks, &spks, &mut kybers, &mut r,
    ))?
    .map_err(map)?;
    // SECURITY-REVIEW: the Kyber and one-time prekeys must be consumed (single use).
    if kybers.record.is_some() || otks.record.is_some() {
        return Err(Error::Internal);
    }
    Ok(Opened { session: record_of(sessions)?, plaintext: secret(out.plaintext) })
}

/// Encrypts a frame in an existing session. Produces only a SignalMessage: if the session has
/// not been acknowledged yet (B before decrypting M4), `State` is returned and nothing is sent.
pub fn encrypt(pair_bytes: &[u8], peer: &[u8], session_bytes: &[u8], plaintext: &[u8], now_ms: u64) -> Result<Sealed, Error> {
    let own = pair(pair_bytes)?;
    let peer_key = identity(peer)?;
    let (me, them) = addresses()?;
    let now = time(now_ms)?;
    let mut ids = PinnedIdentity::new(own, them.clone(), peer_key);
    let mut sessions = OneSession::new(them.clone(), Some(session(session_bytes)?));
    let msg = block(message_encrypt(plaintext, &them, &me, &mut sessions, &mut ids, now, &mut rng()))?.map_err(map)?;
    let ciphertext = match msg {
        CiphertextMessage::SignalMessage(m) => m.serialized().to_vec(),
        _ => return Err(Error::State),
    };
    Ok(Sealed { session: record_of(sessions)?, ciphertext })
}

/// Decrypts a SignalMessage. A PreKeySignalMessage is not accepted outside pairing.
pub fn decrypt(pair_bytes: &[u8], peer: &[u8], session_bytes: &[u8], ciphertext: &[u8]) -> Result<Opened, Error> {
    let own = pair(pair_bytes)?;
    let peer_key = identity(peer)?;
    let msg = SignalMessage::try_from(ciphertext).map_err(map)?;
    let (me, them) = addresses()?;
    let mut ids = PinnedIdentity::new(own, them.clone(), peer_key);
    let mut sessions = OneSession::new(them.clone(), Some(session(session_bytes)?));
    let pt = block(message_decrypt_signal(&msg, &them, &me, &mut sessions, &mut ids, &mut rng()))?.map_err(map)?;
    Ok(Opened { session: record_of(sessions)?, plaintext: secret(pt) })
}

/// Safety number (review 04, section 4): 60 digits as values 0–9.
pub fn fingerprint(local_id: &[u8], local_key: &[u8], remote_id: &[u8], remote_key: &[u8]) -> Result<[u8; FINGERPRINT_DIGITS], Error> {
    if local_id.len() != FINGERPRINT_ID_BYTES || remote_id.len() != FINGERPRINT_ID_BYTES {
        return Err(Error::Length);
    }
    let lk = identity(local_key)?;
    let rk = identity(remote_key)?;
    let fp = Fingerprint::new(FINGERPRINT_VERSION, FINGERPRINT_ITERATIONS, local_id, &lk, remote_id, &rk)
        .map_err(|_| Error::Internal)?;
    let s = fp.display_string().map_err(|_| Error::Internal)?;
    let mut out = [0u8; FINGERPRINT_DIGITS];
    if s.len() != FINGERPRINT_DIGITS {
        return Err(Error::Internal);
    }
    for (o, c) in out.iter_mut().zip(s.bytes()) {
        *o = c.checked_sub(b'0').filter(|d| *d <= 9).ok_or(Error::Internal)?;
    }
    Ok(out)
}

/// Pre-check for the `:parser` process (A22/P1): does libsignal parse the wrapper without keys.
/// 1 = SignalMessage, 2 = PreKeySignalMessage.
pub fn envelope_kind(bytes: &[u8]) -> Result<u8, Error> {
    if SignalMessage::try_from(bytes).is_ok() {
        return Ok(1);
    }
    PreKeySignalMessage::try_from(bytes).map(|_| 2).map_err(map)
}
