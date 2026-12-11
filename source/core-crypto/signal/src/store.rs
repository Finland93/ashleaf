//! libsignal stores for the duration of one JNI call (review 04, 2.4–2.5).
//!
//! Each store holds the state of one contact only. Rust keeps nothing between
//! calls: the state comes serialised from Kotlin and goes back changed.

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, KyberPreKeyId,
    KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress,
    PublicKey, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore,
};

type Result<T> = std::result::Result<T, SignalProtocolError>;

fn refused(what: &'static str) -> SignalProtocolError {
    SignalProtocolError::InvalidState(what, "not allowed".to_owned())
}

/// Pinned identity. **Never trust on first use** (TOFU), unlike
/// libsignal's `InMemIdentityKeyStore`.
///
/// SECURITY-REVIEW: trust only in the key pinned at pairing; the key is never replaced.
pub struct PinnedIdentity {
    own: IdentityKeyPair,
    peer: ProtocolAddress,
    pinned: IdentityKey,
}

impl PinnedIdentity {
    pub fn new(own: IdentityKeyPair, peer: ProtocolAddress, pinned: IdentityKey) -> Self {
        Self { own, peer, pinned }
    }

    /// Public keys are not secrets (rule 13 is about secrets), so an
    /// ordinary comparison is enough.
    fn matches(&self, address: &ProtocolAddress, key: &IdentityKey) -> bool {
        *address == self.peer && *key == self.pinned
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for PinnedIdentity {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        Ok(self.own)
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        Ok(crate::REGISTRATION_ID)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        if self.matches(address, identity) {
            Ok(IdentityChange::NewOrUnchanged)
        } else {
            Err(SignalProtocolError::UntrustedIdentity(address.clone()))
        }
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Result<bool> {
        Ok(self.matches(address, identity))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        Ok((*address == self.peer).then_some(self.pinned))
    }
}

/// The session of one contact.
pub struct OneSession {
    peer: ProtocolAddress,
    pub record: Option<SessionRecord>,
}

impl OneSession {
    pub fn new(peer: ProtocolAddress, record: Option<SessionRecord>) -> Self {
        Self { peer, record }
    }
}

#[async_trait(?Send)]
impl SessionStore for OneSession {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        Ok(if *address == self.peer { self.record.clone() } else { None })
    }

    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Result<()> {
        if *address != self.peer {
            return Err(refused("store_session"));
        }
        self.record = Some(record.clone());
        Ok(())
    }
}

/// One-time EC prekey (at most one). libsignal deletes it after the first message.
pub struct OneTimePreKey {
    pub record: Option<(PreKeyId, PreKeyRecord)>,
}

#[async_trait(?Send)]
impl PreKeyStore for OneTimePreKey {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord> {
        match &self.record {
            Some((id, r)) if *id == prekey_id => Ok(r.clone()),
            _ => Err(SignalProtocolError::InvalidPreKeyId),
        }
    }

    async fn save_pre_key(&mut self, _id: PreKeyId, _record: &PreKeyRecord) -> Result<()> {
        // Prekeys are created only in prekeys_generate, never through libsignal.
        Err(refused("save_pre_key"))
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<()> {
        if matches!(&self.record, Some((id, _)) if *id == prekey_id) {
            self.record = None;
        }
        Ok(())
    }
}

/// Signed prekey (at most one).
pub struct OneSignedPreKey {
    pub record: Option<(SignedPreKeyId, SignedPreKeyRecord)>,
}

#[async_trait(?Send)]
impl SignedPreKeyStore for OneSignedPreKey {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        match &self.record {
            Some((i, r)) if *i == id => Ok(r.clone()),
            _ => Err(SignalProtocolError::InvalidSignedPreKeyId),
        }
    }

    async fn save_signed_pre_key(&mut self, _id: SignedPreKeyId, _record: &SignedPreKeyRecord) -> Result<()> {
        Err(refused("save_signed_pre_key"))
    }
}

/// One-time Kyber prekey. Deleted on use (review 04, 2.3):
/// a second use is an error because the key no longer exists.
///
/// SECURITY-REVIEW: `mark_kyber_pre_key_used` is libsignal's replay gate; it must never
/// succeed twice.
pub struct OneKyberPreKey {
    pub record: Option<(KyberPreKeyId, KyberPreKeyRecord)>,
}

#[async_trait(?Send)]
impl KyberPreKeyStore for OneKyberPreKey {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        match &self.record {
            Some((i, r)) if *i == id => Ok(r.clone()),
            _ => Err(SignalProtocolError::InvalidKyberPreKeyId),
        }
    }

    async fn save_kyber_pre_key(&mut self, _id: KyberPreKeyId, _record: &KyberPreKeyRecord) -> Result<()> {
        Err(refused("save_kyber_pre_key"))
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        _ec_prekey_id: SignedPreKeyId,
        _base_key: &PublicKey,
    ) -> Result<()> {
        match &self.record {
            Some((i, _)) if *i == id => {
                self.record = None;
                Ok(())
            }
            _ => Err(SignalProtocolError::InvalidKyberPreKeyId),
        }
    }
}
