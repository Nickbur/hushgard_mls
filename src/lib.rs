//! Hushgard high_security MLS core (RFC 9420 via OpenMLS), ciphersuite FIPS P-256
//! (H1–H3). We drive a vetted MLS implementation — never hand-roll MLS (H2).
//!
//! The `#[wasm_bindgen]` `MlsClient` holds an OpenMLS provider whose storage is
//! serializable (`export_state`/restore), so the client persists group state
//! encrypted-at-rest between sessions. Credentials start as BasicCredential and are
//! swapped to a CA-issued X.509 credential via `set_certificate` once the client
//! enrolls with the central PKI (H5); capabilities advertise both. Group state is the
//! source of truth in the provider storage; each op loads the group, mutates, persists.

use base64::Engine as _;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::OpenMlsProvider;
use wasm_bindgen::prelude::*;

/// FIPS P-256 ciphersuite (H3).
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// Exporter label of the call-media key (domain separation from any other exported secret).
const CALL_SECRET_LABEL: &str = "hushgard-call-e2ee-v1";
/// Call-media key length in bytes.
const CALL_SECRET_LEN: usize = 32;

/// Advertise support for BOTH Basic and X.509 credentials (H5) + our ciphersuite,
/// so members with X.509 certs can be added.
fn caps() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        None,
        None,
        Some(&[CredentialType::Basic, CredentialType::X509]),
    )
}

fn err<E: std::fmt::Debug>(e: E) -> JsError {
    JsError::new(&format!("{e:?}"))
}

/// An MLS epoch (u64) as a JS number. Exact up to 2^53 — never reached in practice — where a
/// u32 cast would silently wrap at 2^32 on a value the DS and calls order by.
fn epoch_number(epoch: u64) -> f64 {
    epoch as f64
}

/// One group member for `group_members` (JSON): leaf `index` + X.509 `cert` (base64,
/// empty for Basic credentials). The client maps a user (cert CN) to a leaf index.
#[derive(serde::Serialize)]
struct MemberInfo {
    index: u32,
    cert: String,
}

/// Our own provider so we control the (serializable) storage — OpenMlsRustCrypto's
/// storage field is private and it has no "from existing storage" constructor.
#[derive(Default)]
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

impl Provider {
    // MemoryStorage.values is a public HashMap<Vec<u8>,Vec<u8>>; we serialize it as
    // a base64-keyed JSON map (the crate's own file-persistence uses the same shape,
    // but that path is fs-based — not usable in wasm).
    fn from_state(bytes: &[u8]) -> Result<Self, String> {
        let storage = MemoryStorage::default();
        if !bytes.is_empty() {
            // MLS-2: fail LOUD on a corrupt blob instead of silently dropping entries. A
            // half-loaded key store would "succeed" here and then fail to decrypt/commit
            // later; failing here lets the caller (mlsStore.init, AC6) discard the blob and
            // re-provision a clean identity.
            let ser = serde_json::from_slice::<std::collections::HashMap<String, String>>(bytes)
                .map_err(|e| format!("mls state: top-level parse failed: {e:?}"))?;
            let b64 = base64::engine::general_purpose::STANDARD;
            // MLS-6: recover a poisoned lock instead of panicking (unreachable in single-
            // threaded wasm, but a panic would abort the whole client).
            let mut map = storage.values.write().unwrap_or_else(|e| e.into_inner());
            for (k, v) in ser {
                let kb = b64
                    .decode(&k)
                    .map_err(|e| format!("mls state: bad key base64: {e:?}"))?;
                let vb = b64
                    .decode(&v)
                    .map_err(|e| format!("mls state: bad value base64: {e:?}"))?;
                map.insert(kb, vb);
            }
        }
        Ok(Self {
            crypto: RustCrypto::default(),
            storage,
        })
    }
    fn export(&self) -> Result<Vec<u8>, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let map = self
            .storage
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner()); // MLS-6
        let ser: std::collections::HashMap<String, String> = map
            .iter()
            .map(|(k, v)| (b64.encode(k), b64.encode(v)))
            .collect();
        // MLS-5: propagate a serialize failure instead of emitting an EMPTY buffer, which would
        // otherwise overwrite good persisted state with nothing on the next persist().
        serde_json::to_vec(&ser).map_err(|e| format!("mls state: serialize failed: {e:?}"))
    }
}

/// Result of staging an add: the Commit (fan out to existing members via the DS) and
/// the Welcome (deliver to the new member). The ratchet tree is exported SEPARATELY via
/// `export_tree` AFTER the Commit is accepted + merged, so it reflects the post-commit
/// tree the Welcome expects (two-phase; exporting it pre-merge yields a TreeHashMismatch).
#[wasm_bindgen]
pub struct AddResult {
    commit: Vec<u8>,
    welcome: Vec<u8>,
}

#[wasm_bindgen]
impl AddResult {
    #[wasm_bindgen(getter)]
    pub fn commit(&self) -> Vec<u8> {
        self.commit.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn welcome(&self) -> Vec<u8> {
        self.welcome.clone()
    }
}

/// A processed inbound message.
#[wasm_bindgen]
pub struct Decoded {
    kind: String,
    content: Vec<u8>,
}

#[wasm_bindgen]
impl Decoded {
    /// "application" (content = plaintext) | "commit" (membership changed) | "other".
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.kind.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn content(&self) -> Vec<u8> {
        self.content.clone()
    }
}

#[wasm_bindgen]
pub struct MlsClient {
    provider: Provider,
    signer: Option<SignatureKeyPair>,
    cwk: Option<CredentialWithKey>,
}

#[wasm_bindgen]
impl MlsClient {
    /// Restore a client from persisted state (or empty when `state` is omitted). Fails on a
    /// corrupt blob (MLS-2) so the caller can discard it and re-provision instead of running on
    /// a silently half-loaded key store.
    #[wasm_bindgen(constructor)]
    pub fn new(state: Option<Box<[u8]>>) -> Result<MlsClient, JsError> {
        Ok(MlsClient {
            provider: Provider::from_state(state.as_deref().unwrap_or(&[])).map_err(err)?,
            signer: None,
            cwk: None,
        })
    }

    /// Serialize all state (keys + groups) for encrypted-at-rest persistence. Fails (rather than
    /// returning an empty buffer) if serialization fails, so a bad persist can't wipe good state.
    pub fn export_state(&self) -> Result<Vec<u8>, JsError> {
        self.provider.export().map_err(err)
    }

    /// Create this device's identity (P-256 signature keypair + credential),
    /// persist the signer, and return the public signature key (bytes).
    pub fn create_identity(&mut self, name: &str) -> Result<Vec<u8>, JsError> {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(err)?;
        signer.store(self.provider.storage()).map_err(err)?;
        let pubkey = signer.public().to_vec();
        self.cwk = Some(CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: pubkey.clone().into(),
        });
        self.signer = Some(signer);
        Ok(pubkey)
    }

    /// Reload a previously-created identity from persisted state.
    pub fn load_identity(&mut self, name: &str, sig_pub: &[u8]) -> Result<(), JsError> {
        let signer = SignatureKeyPair::read(
            self.provider.storage(),
            sig_pub,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| JsError::new("signer not found in state"))?;
        self.cwk = Some(CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: sig_pub.to_vec().into(),
        });
        self.signer = Some(signer);
        Ok(())
    }

    /// Swap the identity's credential to the enrolled X.509 cert chain (H5) —
    /// keeps the same P-256 signer. Call after enrolling with the central PKI.
    /// The chain bytes are opaque to MLS; peers validate them against the root CA
    /// (see `member_certificates`).
    pub fn set_certificate(&mut self, cert_chain: &[u8]) -> Result<(), JsError> {
        let pubkey = self.signer()?.public().to_vec();
        self.cwk = Some(CredentialWithKey {
            credential: Credential::new(CredentialType::X509, cert_chain.to_vec()),
            signature_key: pubkey.into(),
        });
        Ok(())
    }

    /// The X.509 credential (cert chain, base64) of every member of a group, for
    /// client-side chain validation against the network root CA (H5–H7).
    pub fn member_certificates(&self, group_id: &[u8]) -> Result<Vec<String>, JsError> {
        use base64::engine::general_purpose::STANDARD;
        let group = self.load_group(group_id)?;
        let mut out = Vec::new();
        for m in group.members() {
            if m.credential.credential_type() == CredentialType::X509 {
                out.push(STANDARD.encode(m.credential.serialized_content()));
            }
        }
        Ok(out)
    }

    /// Members as JSON `[{ "index", "cert"(base64) }]` — the client maps a user (by
    /// cert CN) to a leaf index for removal. Each device is its own leaf (H8).
    pub fn group_members(&self, group_id: &[u8]) -> Result<String, JsError> {
        use base64::engine::general_purpose::STANDARD;
        let group = self.load_group(group_id)?;
        let members: Vec<MemberInfo> = group
            .members()
            .map(|m| MemberInfo {
                index: m.index.u32(),
                cert: if m.credential.credential_type() == CredentialType::X509 {
                    STANDARD.encode(m.credential.serialized_content())
                } else {
                    String::new()
                },
            })
            .collect();
        serde_json::to_string(&members).map_err(err)
    }

    /// Remove one or more leaves by index → a single Commit (fan out via the DS).
    /// Rotates keys (post-compromise security): the removed leaves cannot read future
    /// messages. Pass every leaf index of a user to remove all their devices (H8) in
    /// one atomic epoch bump.
    pub fn remove_members(
        &mut self,
        group_id: &[u8],
        indices: Vec<u32>,
    ) -> Result<Vec<u8>, JsError> {
        let leaves: Vec<LeafNodeIndex> = indices.into_iter().map(LeafNodeIndex::new).collect();
        let mut group = self.load_group(group_id)?;
        let (commit, _welcome, _gi) = group
            .remove_members(&self.provider, self.signer()?, &leaves)
            .map_err(err)?;
        // Two-phase (DS-safe): stage only — caller submits the Commit, then merge_commit
        // on accept / clear_commit on epoch conflict (see add_member).
        commit.tls_serialize_detached().map_err(err)
    }

    fn signer(&self) -> Result<&SignatureKeyPair, JsError> {
        self.signer
            .as_ref()
            .ok_or_else(|| JsError::new("no identity"))
    }
    fn cwk(&self) -> Result<CredentialWithKey, JsError> {
        self.cwk.clone().ok_or_else(|| JsError::new("no identity"))
    }

    /// MLS-3: `KeyPackageIn::validate` only checks a KeyPackage's self-signature, NOT that its
    /// credential is CA-issued. In a CA-backed group — one where THIS client is enrolled with an
    /// X.509 credential — a Basic (unverifiable) member could be minted by a malicious node for a
    /// victim's userId and added, shown merely "unverified". So once a CA is in play, refuse any
    /// member whose leaf credential isn't X.509. A dev / unenrolled client (still Basic itself) has
    /// no CA, so Basic members are still permitted there. Returns `String` (not `JsError`, which
    /// panics off-wasm) so the check is unit-testable; `add_member` wraps it with `err`.
    fn require_verifiable_member(&self, kp: &KeyPackage) -> Result<(), String> {
        let adder_is_x509 = self
            .cwk
            .as_ref()
            .is_some_and(|c| c.credential.credential_type() == CredentialType::X509);
        if adder_is_x509 && kp.leaf_node().credential().credential_type() != CredentialType::X509 {
            return Err(
                "high_security: refusing to add a non-X.509 (unverified) member to a CA-backed group"
                    .into(),
            );
        }
        Ok(())
    }

    /// A fresh KeyPackage (publish so others can add this device). Returns the
    /// serialized KeyPackage; its private material is persisted in state.
    pub fn create_key_package(&mut self) -> Result<Vec<u8>, JsError> {
        let cwk = self.cwk()?;
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(caps())
            .build(CIPHERSUITE, &self.provider, self.signer()?, cwk)
            .map_err(err)?;
        bundle.key_package().tls_serialize_detached().map_err(err)
    }

    /// Create a new high_security group; returns its group id. Pass `group_id` to
    /// pin it (we use the chat id, so chatId == MLS groupId everywhere).
    pub fn create_group(&mut self, group_id: Option<Box<[u8]>>) -> Result<Vec<u8>, JsError> {
        let cwk = self.cwk()?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(caps())
            .build();
        let group = match group_id {
            Some(gid) => MlsGroup::new_with_group_id(
                &self.provider,
                self.signer()?,
                &config,
                GroupId::from_slice(&gid),
                cwk,
            )
            .map_err(err)?,
            None => MlsGroup::new(&self.provider, self.signer()?, &config, cwk).map_err(err)?,
        };
        Ok(group.group_id().as_slice().to_vec())
    }

    /// Current MLS epoch of a group (for the DS one-Commit-per-epoch check).
    pub fn group_epoch(&self, group_id: &[u8]) -> Result<f64, JsError> {
        Ok(epoch_number(self.load_group(group_id)?.epoch().as_u64()))
    }

    /// The call-media E2EE key of a high_security group: a 32-byte MLS exporter secret
    /// (RFC 9420 §8.5) of the CURRENT epoch under the fixed label [`CALL_SECRET_LABEL`],
    /// bound to one call by `context` (the call id). Every member in the same epoch derives
    /// the identical key; any Commit (member added/removed) changes it, so a removed member
    /// cannot derive the key of a later epoch.
    pub fn export_call_secret(&self, group_id: &[u8], context: &[u8]) -> Result<Vec<u8>, JsError> {
        self.call_secret(group_id, context).map_err(err)
    }

    /// Inner layer of `export_call_secret` returning `String` errors so it is unit-testable natively
    /// (a `JsError` cannot be constructed off-wasm).
    fn call_secret(&self, group_id: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
        let gid = GroupId::from_slice(group_id);
        let group = MlsGroup::load(self.provider.storage(), &gid)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "group not found".to_string())?;
        group
            .export_secret(&self.provider, CALL_SECRET_LABEL, context, CALL_SECRET_LEN)
            .map_err(|e| format!("{e:?}"))
    }

    /// Whether this client already holds the group (has joined / created it). Lets the
    /// UI show a "waiting to be admitted" state for a new device (H8) not yet added.
    pub fn has_group(&self, group_id: &[u8]) -> bool {
        let gid = GroupId::from_slice(group_id);
        matches!(MlsGroup::load(self.provider.storage(), &gid), Ok(Some(_)))
    }

    fn load_group(&self, group_id: &[u8]) -> Result<MlsGroup, JsError> {
        let gid = GroupId::from_slice(group_id);
        MlsGroup::load(self.provider.storage(), &gid)
            .map_err(err)?
            .ok_or_else(|| JsError::new("group not found"))
    }

    /// Add a member by their published KeyPackage → Commit + Welcome (+ ratchet tree).
    pub fn add_member(
        &mut self,
        group_id: &[u8],
        key_package: &[u8],
    ) -> Result<AddResult, JsError> {
        let mut group = self.load_group(group_id)?;
        let kp_in = KeyPackageIn::tls_deserialize_exact(key_package).map_err(err)?;
        let kp = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(err)?;
        // MLS-3: reject an unverifiable (non-X.509) member in a CA-backed group.
        self.require_verifiable_member(&kp).map_err(err)?;
        let (commit, welcome, _gi) = group
            .add_members(&self.provider, self.signer()?, &[kp])
            .map_err(err)?;
        // Two-phase (DS-safe): DON'T merge yet — the Delivery Service enforces one
        // Commit per epoch, so the caller submits `commit` first and only then calls
        // `merge_commit` (on accept) or `clear_commit` (on epoch conflict). Merging
        // eagerly would diverge our state from the group if another member's Commit won.
        Ok(AddResult {
            commit: commit.tls_serialize_detached().map_err(err)?,
            welcome: welcome.tls_serialize_detached().map_err(err)?,
        })
    }

    /// Merge our own pending Commit once the DS accepted it (two-phase step 2, accept).
    pub fn merge_commit(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        let mut group = self.load_group(group_id)?;
        group.merge_pending_commit(&self.provider).map_err(err)
    }

    /// Export the group's ratchet tree (post-merge) to send alongside a Welcome so the
    /// new member can join. Call AFTER `merge_commit` so the tree hash matches the Welcome.
    pub fn export_tree(&self, group_id: &[u8]) -> Result<Vec<u8>, JsError> {
        self.load_group(group_id)?
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(err)
    }

    /// Discard our own pending Commit when the DS rejected it (epoch conflict); we then
    /// process the winning Commit that arrives via the DS instead (two-phase step 2, reject).
    pub fn clear_commit(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        let mut group = self.load_group(group_id)?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(err)
    }

    /// Join a group from a Welcome (+ the group's ratchet tree). Returns group id.
    pub fn join(&mut self, welcome: &[u8], ratchet_tree: &[u8]) -> Result<Vec<u8>, JsError> {
        let welcome_in = MlsMessageIn::tls_deserialize_exact(welcome).map_err(err)?;
        let welcome = match welcome_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(JsError::new("not a welcome")),
        };
        let rt = RatchetTreeIn::tls_deserialize_exact(ratchet_tree).map_err(err)?;
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &MlsGroupJoinConfig::default(),
            welcome,
            Some(rt),
        )
        .map_err(err)?;
        let group = staged.into_group(&self.provider).map_err(err)?;
        Ok(group.group_id().as_slice().to_vec())
    }

    /// Encrypt an application message for a group.
    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        let mut group = self.load_group(group_id)?;
        let out = group
            .create_message(&self.provider, self.signer()?, plaintext)
            .map_err(err)?;
        out.tls_serialize_detached().map_err(err)
    }

    /// Process an inbound message (application ciphertext or a handshake Commit).
    pub fn process(&mut self, group_id: &[u8], message: &[u8]) -> Result<Decoded, JsError> {
        let mut group = self.load_group(group_id)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(message).map_err(err)?;
        let protocol = msg_in.try_into_protocol_message().map_err(err)?;
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(err)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Decoded {
                kind: "application".into(),
                content: app.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group.merge_staged_commit(&self.provider, *staged).map_err(err)?;
                Ok(Decoded { kind: "commit".into(), content: vec![] })
            }
            // MLS-7: the app's DS protocol only ever exchanges application messages + self-contained
            // Commits (add_member/remove_members). A bare Proposal / external-join proposal (or any
            // other content) is unexpected and was previously swallowed as "other" — reject it loudly
            // so a misbehaving or incompatible peer is surfaced instead of silently dropped.
            _ => Err(JsError::new(
                "unexpected MLS message (protocol carries application messages + full commits only)",
            )),
        }
    }
}

// --- WASM feasibility marker (kept) ---
#[wasm_bindgen]
pub fn p256_ciphersuite() -> u16 {
    CIPHERSUITE as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_number_keeps_epochs_past_u32() {
        assert_eq!(epoch_number(0), 0.0);
        // A u32 cast wrapped this to 5.
        assert_eq!(epoch_number(u64::from(u32::MAX) + 6), 4_294_967_301.0);
        assert_eq!(epoch_number(1 << 53), 9_007_199_254_740_992.0);
    }

    #[test]
    fn x509_credential_lifecycle() {
        // X.509 credentials (H5) carry the enrolled cert chain (opaque to MLS here).
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        alice.set_certificate(b"cert-chain-alice").unwrap();
        let gid = alice.create_group(None).unwrap();

        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        bob.set_certificate(b"cert-chain-bob").unwrap();
        let kp = bob.create_key_package().unwrap();

        let add = alice.add_member(&gid, &kp).unwrap();
        alice.merge_commit(&gid).unwrap(); // two-phase: accept our own add
        let tree = alice.export_tree(&gid).unwrap(); // post-merge tree for the joiner
        bob.join(&add.welcome, &tree).unwrap();

        let certs = alice.member_certificates(&gid).unwrap();
        assert_eq!(certs.len(), 2); // both members carry X509 credentials

        let ct = alice.encrypt(&gid, b"hi").unwrap();
        let dec = bob.process(&gid, &ct).unwrap();
        assert_eq!(dec.content(), b"hi");
    }

    #[test]
    fn two_party_roundtrip_with_persistence() {
        // Alice: identity + group; Bob: identity + KeyPackage.
        let mut alice = MlsClient::new(None).unwrap();
        let alice_pub = alice.create_identity("alice").unwrap();
        let gid = alice.create_group(None).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);

        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        let bob_kp = bob.create_key_package().unwrap();

        // Alice adds Bob → Commit + Welcome, then accepts (two-phase) + exports the tree.
        let add = alice.add_member(&gid, &bob_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();

        // Persistence: Alice reloads from her exported state before messaging.
        // (In the app, JS persists (name, sigPub) alongside the encrypted blob.)
        let alice_state = alice.export_state().unwrap();
        let mut alice2 = MlsClient::new(Some(alice_state.into_boxed_slice())).unwrap();
        alice2.load_identity("alice", &alice_pub).unwrap();

        // Bob joins from the Welcome + post-merge ratchet tree.
        let bob_gid = bob.join(&add.welcome, &tree).unwrap();
        assert_eq!(bob_gid, gid);

        // Alice2 (reloaded) → Bob application message decrypts.
        let ct = alice2.encrypt(&gid, b"hello from reloaded alice").unwrap();
        let decoded = bob.process(&bob_gid, &ct).unwrap();
        assert_eq!(decoded.kind(), "application");
        assert_eq!(decoded.content(), b"hello from reloaded alice");
    }

    #[test]
    fn remove_member_rotates() {
        // Alice creates a group and adds Bob.
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        let gid = alice.create_group(None).unwrap();

        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        let bob_kp = bob.create_key_package().unwrap();
        let add = alice.add_member(&gid, &bob_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome, &tree).unwrap();

        // Roster = 2; Bob is the higher leaf index (Alice=0, Bob=1).
        let members: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(members.len(), 2);
        let bob_index = members
            .iter()
            .map(|m| m["index"].as_u64().unwrap())
            .max()
            .unwrap() as u32;

        // Remove Bob → a non-empty Commit; accept it (two-phase) → roster drops to 1.
        let commit = alice.remove_members(&gid, vec![bob_index]).unwrap();
        assert!(!commit.is_empty());
        alice.merge_commit(&gid).unwrap();
        let after: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(after.len(), 1);

        // Alice (sole remaining member) can still send after the rotation.
        let ct = alice.encrypt(&gid, b"post-removal").unwrap();
        assert!(!ct.is_empty());
    }

    #[test]
    fn corrupt_state_fails_loud() {
        // MLS-2: a corrupt blob must ERROR (so the constructor propagates it and the caller
        // re-provisions), not silently start on a half-loaded store. Tested at the Provider layer,
        // which returns Result<_, String>: the public constructor wraps this in a JsError, whose
        // construction panics off-wasm — so the Err path can only be exercised natively here.
        assert!(Provider::from_state(b"not json").is_err()); // non-JSON top level
        assert!(Provider::from_state(br#"{"a":"@@@"}"#).is_err()); // valid map, non-base64 value
        assert!(Provider::from_state(b"").is_ok()); // empty = fresh client, not an error
    }

    #[test]
    fn ca_backed_group_rejects_basic_member() {
        // A validated KeyPackage from an UNENROLLED bob carries a Basic credential.
        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        let basic_kp_bytes = bob.create_key_package().unwrap();
        let validate = |c: &MlsClient| {
            KeyPackageIn::tls_deserialize_exact(&basic_kp_bytes)
                .unwrap()
                .validate(c.provider.crypto(), ProtocolVersion::Mls10)
                .unwrap()
        };

        // MLS-3: an ENROLLED (X.509) admin refuses the unverifiable Basic member.
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        alice.set_certificate(b"cert-chain-alice").unwrap();
        assert!(alice.require_verifiable_member(&validate(&alice)).is_err());

        // Dev path: an unenrolled (Basic) admin has no CA → Basic members are still allowed.
        let mut dev = MlsClient::new(None).unwrap();
        dev.create_identity("dev").unwrap();
        assert!(dev.require_verifiable_member(&validate(&dev)).is_ok());
        // (The X.509-adder + X.509-member happy path is covered by `x509_credential_lifecycle`,
        // which adds a certificated bob through the full `add_member`.)
    }

    #[test]
    fn call_secret_is_shared_per_epoch_and_per_call() {
        // Alice + Bob in one group (epoch 1 after the add).
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        let gid = alice.create_group(None).unwrap();
        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        let bob_kp = bob.create_key_package().unwrap();
        let add = alice.add_member(&gid, &bob_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome, &tree).unwrap();

        // Same epoch + same call → both members derive the identical 32-byte key.
        let a1 = alice.call_secret(&gid, b"call-1").unwrap();
        let b1 = bob.call_secret(&gid, b"call-1").unwrap();
        assert_eq!(a1.len(), 32);
        assert_eq!(a1, b1);
        // Another call in the same epoch gets a different key.
        assert_ne!(a1, alice.call_secret(&gid, b"call-2").unwrap());

        // A Commit (here: Carol joins) moves the group to a new epoch → a different key.
        let mut carol = MlsClient::new(None).unwrap();
        carol.create_identity("carol").unwrap();
        let carol_kp = carol.create_key_package().unwrap();
        let add2 = alice.add_member(&gid, &carol_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process(&gid, &add2.commit).unwrap();
        let a2 = alice.call_secret(&gid, b"call-1").unwrap();
        assert_ne!(a1, a2);
        assert_eq!(a2, bob.call_secret(&gid, b"call-1").unwrap());

        // An unknown group is an error, not a key.
        assert!(alice.call_secret(b"no-such-group", b"call-1").is_err());
    }

    /// Alice (identity + group) and a fresh Bob key package.
    fn alice_with_group(gid: Option<&[u8]>) -> (MlsClient, Vec<u8>) {
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        let gid = alice.create_group(gid.map(Box::<[u8]>::from)).unwrap();
        (alice, gid)
    }

    fn bob_key_package(name: &str, cert: Option<&[u8]>) -> (MlsClient, Vec<u8>) {
        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity(name).unwrap();
        if let Some(c) = cert {
            bob.set_certificate(c).unwrap();
        }
        let kp = bob.create_key_package().unwrap();
        (bob, kp)
    }

    #[test]
    fn p256_ciphersuite_returns_expected_id() {
        // MLS_128_DHKEMP256_AES128GCM_SHA256_P256 = 0x0002 (RFC 9420 §17.1).
        assert_eq!(p256_ciphersuite(), 2);
    }

    #[test]
    fn create_group_with_explicit_id_is_pinned() {
        let (alice, gid) = alice_with_group(Some(b"chat-42"));
        assert_eq!(gid, b"chat-42");
        assert!(alice.has_group(b"chat-42"));
        assert_eq!(alice.group_epoch(b"chat-42").unwrap(), 0.0);
        // A generated id differs from the pinned one and is non-empty.
        let (_other, generated) = alice_with_group(None);
        assert!(!generated.is_empty());
        assert_ne!(generated, gid);
    }

    #[test]
    fn add_result_getters_return_commit_and_welcome_bytes() {
        let (mut alice, gid) = alice_with_group(None);
        let (mut bob, kp) = bob_key_package("bob", None);
        let add = alice.add_member(&gid, &kp).unwrap();

        // Getters hand out the staged bytes (repeatable, owned copies).
        let commit = add.commit();
        let welcome = add.welcome();
        assert!(!commit.is_empty());
        assert!(!welcome.is_empty());
        assert_ne!(commit, welcome);
        assert_eq!(commit, add.commit);
        assert_eq!(welcome, add.welcome);

        // The welcome getter output is a valid Welcome that Bob can join with.
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        assert_eq!(bob.join(&welcome, &tree).unwrap(), gid);
    }

    #[test]
    fn group_members_lists_x509_certs_and_basic_as_empty() {
        // The credential is captured at group creation, so enroll BEFORE creating the group.
        let mut alice = MlsClient::new(None).unwrap();
        alice.create_identity("alice").unwrap();
        alice.set_certificate(b"cert-chain-alice").unwrap();
        let gid = alice.create_group(None).unwrap();
        let (_bob, kp) = bob_key_package("bob", Some(b"cert-chain-bob"));
        alice.add_member(&gid, &kp).unwrap();
        alice.merge_commit(&gid).unwrap();

        let members: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(members.len(), 2);
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut certs: Vec<String> = members
            .iter()
            .map(|m| m["cert"].as_str().unwrap().to_string())
            .collect();
        certs.sort();
        let mut expected = vec![
            b64.encode(b"cert-chain-alice"),
            b64.encode(b"cert-chain-bob"),
        ];
        expected.sort();
        assert_eq!(certs, expected);

        // A Basic-credential group reports an empty cert for its sole member.
        let (basic, bgid) = alice_with_group(None);
        let solo: Vec<serde_json::Value> =
            serde_json::from_str(&basic.group_members(&bgid).unwrap()).unwrap();
        assert_eq!(solo.len(), 1);
        assert_eq!(solo[0]["index"].as_u64().unwrap(), 0);
        assert_eq!(solo[0]["cert"].as_str().unwrap(), "");
    }

    #[test]
    fn clear_commit_discards_pending_add() {
        let (mut alice, gid) = alice_with_group(None);
        let (_bob, bob_kp) = bob_key_package("bob", None);
        alice.add_member(&gid, &bob_kp).unwrap();

        // DS rejected the commit: drop it; the epoch and roster are unchanged.
        alice.clear_commit(&gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);
        let members: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(members.len(), 1);

        // The group is usable again: a fresh add + merge advances the epoch with 2 members.
        let (_carol, carol_kp) = bob_key_package("carol", None);
        alice.add_member(&gid, &carol_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 1.0);
        let after: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(after.len(), 2);
    }

    #[test]
    fn export_call_secret_matches_across_members_and_differs_per_context() {
        let (mut alice, gid) = alice_with_group(None);
        let (mut bob, kp) = bob_key_package("bob", None);
        let add = alice.add_member(&gid, &kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome(), &tree).unwrap();

        let a = alice.export_call_secret(&gid, b"call-1").unwrap();
        let b = bob.export_call_secret(&gid, b"call-1").unwrap();
        assert_eq!(a.len(), CALL_SECRET_LEN);
        assert_eq!(a, b);
        assert_ne!(a, alice.export_call_secret(&gid, b"call-2").unwrap());
    }

    #[test]
    fn process_commit_merges_and_reports_commit_kind() {
        let (mut alice, gid) = alice_with_group(None);
        let (mut bob, bob_kp) = bob_key_package("bob", None);
        let add = alice.add_member(&gid, &bob_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome(), &tree).unwrap();

        // Carol joins via a Commit that Bob processes: kind "commit", epoch advances.
        let (_carol, carol_kp) = bob_key_package("carol", None);
        let add2 = alice.add_member(&gid, &carol_kp).unwrap();
        alice.merge_commit(&gid).unwrap();
        let decoded = bob.process(&gid, &add2.commit()).unwrap();
        assert_eq!(decoded.kind(), "commit");
        assert!(decoded.content().is_empty());
        assert_eq!(bob.group_epoch(&gid).unwrap(), 2.0);
        assert_eq!(
            bob.group_epoch(&gid).unwrap(),
            alice.group_epoch(&gid).unwrap()
        );
    }

    #[test]
    fn exported_state_roundtrips_clean() {
        // MLS-5: a real exported blob is non-empty and round-trips back into a working client
        // (the Ok path, which never constructs a JsError).
        let mut alice = MlsClient::new(None).unwrap();
        let pubkey = alice.create_identity("alice").unwrap();
        let gid = alice.create_group(None).unwrap();
        let blob = alice.export_state().unwrap();
        assert!(!blob.is_empty());
        let mut restored = MlsClient::new(Some(blob.into_boxed_slice())).unwrap();
        restored.load_identity("alice", &pubkey).unwrap();
        assert!(restored.has_group(&gid));
    }
}
