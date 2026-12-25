//! Hushgard high_security MLS core (RFC 9420 via OpenMLS), hybrid post-quantum ciphersuite
//! MLKEM768P256 with P-256 signatures (H1-H3, Hushgard Crypto v2 §8). We drive a vetted MLS implementation, never hand-roll MLS (H2).
//!
//! The `#[wasm_bindgen]` `MlsClient` holds an OpenMLS provider whose storage is
//! serializable (`export_state`/restore), so the client persists group state
//! encrypted-at-rest between sessions. Credentials start as BasicCredential and are
//! swapped to a CA-issued X.509 credential via `set_certificate` once the client
//! enrolls with the central PKI (H5); capabilities advertise both. Group state is the
//! source of truth in the provider storage; each op loads the group, mutates, persists.
//!
//! A staged Commit is kept there too (OpenMLS's part of it, plus the sent bytes here), so a client that stopped
//! between sending it and merging it finishes the job after a restart: see `pending_commit`.
//!
//! `process` also says who sent what it opened (`Decoded::sender`), from the leaf MLS verified the signature
//! against. The delivery service's word on the author counts for nothing until the app has compared the two.

use base64::Engine as _;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;
use wasm_bindgen::prelude::*;

/// Hybrid post-quantum key exchange (ML-KEM-768 + P-256, draft-ietf-mls-pq-ciphersuites) with
/// AES-128-GCM, SHA-256 and ECDSA P-256 signatures: the FIPS choices of H3 and the X.509 P-256 PKI
/// stay, only the KEM becomes hybrid, so ciphertext recorded today resists a future quantum computer.
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256;

/// Epochs whose message keys a group keeps after moving on. Every membership change and every weekly certificate
/// renewal is a new epoch, and a message sent just before one and delivered just after would otherwise never open.
/// Three keeps that window small: a device that leaks its state exposes at most these past epochs.
const PAST_EPOCHS: usize = 3;

/// Exporter label of the call-media key (domain separation from any other exported secret).
const CALL_SECRET_LABEL: &str = "hushgard-call-e2ee-v1";
/// Call-media key length in bytes.
const CALL_SECRET_LEN: usize = 32;

/// Our own records in the provider storage, under prefixes no OpenMLS key starts with, so `export_state` carries
/// them together with the groups they belong to.
const STAGED_PREFIX: &[u8] = b"hushgard/staged/";
const WELCOMES_PREFIX: &[u8] = b"hushgard/welcomes/";
const PAST_KEYS_PREFIX: &[u8] = b"hushgard/past-keys/";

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

/// An error as text, for the inner layers that return `String` (a `JsError` panics off-wasm, so those layers are the
/// ones native tests reach). One function rather than a closure per call keeps every error path counted once.
fn text<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

fn err<E: std::fmt::Debug>(e: E) -> JsError {
    JsError::new(&format!("{e:?}"))
}

/// An MLS epoch (u64) as a JS number. Exact up to 2^53, never reached in practice, where a
/// u32 cast would silently wrap at 2^32 on a value the DS and calls order by.
fn epoch_number(epoch: u64) -> f64 {
    epoch as f64
}

/// The X.509 chain a credential carries (base64), `None` for a Basic credential.
fn x509_chain_b64(credential: &Credential) -> Option<String> {
    (credential.credential_type() == CredentialType::X509)
        .then(|| base64::engine::general_purpose::STANDARD.encode(credential.serialized_content()))
}

/// What a leaf claims (JSON): `sig_pub` (base64 of the signature public key, a 65-byte uncompressed P-256
/// point) and `cert` (base64 X.509 chain, empty for a Basic credential). MLS treats the chain as opaque, so
/// the app has to check that the certificate's public key is exactly `sig_pub`, or anyone could carry
/// another person's certificate.
#[derive(serde::Serialize)]
struct LeafInfo {
    sig_pub: String,
    cert: String,
}

impl LeafInfo {
    fn new(signature_key: &[u8], credential: &Credential) -> Self {
        Self::with_sig_pub(encode(signature_key), credential)
    }

    fn with_sig_pub(sig_pub: String, credential: &Credential) -> Self {
        Self {
            sig_pub,
            cert: x509_chain_b64(credential).unwrap_or_default(),
        }
    }
}

/// One group member for `group_members` (JSON): leaf `index` plus its `LeafInfo`.
#[derive(serde::Serialize)]
struct MemberInfo {
    index: u32,
    #[serde(flatten)]
    leaf: LeafInfo,
}

/// Who MLS authenticated as the author of a processed message, for `Decoded::sender` (JSON): the `group_members`
/// entry of the leaf that signed it, as that leaf was in the message's epoch, plus what kind of credential it holds.
#[derive(serde::Serialize)]
struct SenderInfo {
    #[serde(flatten)]
    member: MemberInfo,
    credential_type: &'static str,
    identity: String,
}

fn sender_json(
    index: LeafNodeIndex,
    sig_pub: String,
    credential: &Credential,
) -> Result<String, String> {
    let (credential_type, identity) = match credential.credential_type() {
        CredentialType::Basic => ("basic", encode(credential.serialized_content())),
        CredentialType::X509 => ("x509", String::new()),
        _ => ("other", String::new()),
    };
    serde_json::to_string(&SenderInfo {
        member: MemberInfo {
            index: index.u32(),
            leaf: LeafInfo::with_sig_pub(sig_pub, credential),
        },
        credential_type,
        identity,
    })
    .map_err(text)
}

/// The signature key (base64) of every leaf of one epoch. OpenMLS keeps the leaves of past epochs to open late messages but
/// does not hand them out, and by then a leaf index may belong to someone else, so they are noted here as each epoch
/// ends.
#[derive(serde::Serialize, serde::Deserialize)]
struct EpochKeys {
    epoch: u64,
    keys: std::collections::BTreeMap<u32, String>,
}

impl EpochKeys {
    fn of(group: &MlsGroup) -> Self {
        Self {
            epoch: group.epoch().as_u64(),
            keys: group
                .members()
                .map(|m| (m.index.u32(), encode(&m.signature_key)))
                .collect(),
        }
    }
}

/// The Commit staged for a group, as it was sent (base64), and the Welcome of an add that named its invitee.
#[derive(serde::Serialize, serde::Deserialize)]
struct StagedRecord {
    commit: String,
    invite: Option<Invite>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Invite {
    user_id: String,
    welcome: String,
}

/// A Welcome of an accepted add that the delivery service has yet to take, with the ratchet tree of the epoch it
/// joins (base64 both). Listed by `undelivered_welcomes`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WaitingWelcome {
    user_id: String,
    welcome: String,
    tree: String,
}

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Our own provider so we control the (serializable) storage: the stock providers keep their
/// storage private and have no "from existing storage" constructor. Crypto is libcrux: of the
/// OpenMLS crypto providers it is the one implementing the hybrid ML-KEM-768 + P-256 KEM of our
/// ciphersuite (its ML-KEM is formally verified).
struct Provider {
    crypto: CryptoProvider,
    storage: MemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &CryptoProvider {
        &self.crypto
    }
}

fn record_key(prefix: &[u8], group_id: &[u8]) -> Vec<u8> {
    [prefix, group_id].concat()
}

impl Provider {
    fn record<T: serde::de::DeserializeOwned>(
        &self,
        prefix: &[u8],
        group_id: &[u8],
    ) -> Result<Option<T>, String> {
        let map = self
            .storage
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner()); // MLS-6
        map.get(&record_key(prefix, group_id))
            .map(|bytes| serde_json::from_slice(bytes).map_err(text))
            .transpose()
    }

    fn put_record<T: serde::Serialize>(
        &self,
        prefix: &[u8],
        group_id: &[u8],
        value: &T,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(value).map_err(text)?;
        let mut map = self
            .storage
            .values
            .write()
            .unwrap_or_else(|e| e.into_inner()); // MLS-6
        map.insert(record_key(prefix, group_id), bytes);
        Ok(())
    }

    fn delete_record(&self, prefix: &[u8], group_id: &[u8]) {
        let mut map = self
            .storage
            .values
            .write()
            .unwrap_or_else(|e| e.into_inner()); // MLS-6
        map.remove(&record_key(prefix, group_id));
    }

    // MemoryStorage.values is a public HashMap<Vec<u8>,Vec<u8>>; we serialize it as
    // a base64-keyed JSON map (the crate's own file-persistence uses the same shape,
    // but that path is fs-based, not usable in wasm).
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
            crypto: CryptoProvider::new()
                .map_err(|e| format!("mls crypto: no system randomness: {e:?}"))?,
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
    sender: String,
}

#[wasm_bindgen]
impl Decoded {
    /// "application" (content = plaintext) | "commit" (a new epoch: members or their certificates changed).
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.kind.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn content(&self) -> Vec<u8> {
        self.content.clone()
    }
    /// Who wrote the message, or committed, as MLS authenticated it: JSON `{ "index", "sig_pub", "cert",
    /// "credential_type", "identity" }`. The first three are the sender's `group_members` entry in the epoch of the
    /// message; `credential_type` is "x509" (`cert` is the base64 chain) or "basic" (`identity` is the base64 name).
    /// Hold it against the author the delivery service claims and drop the message when they differ.
    #[wasm_bindgen(getter)]
    pub fn sender(&self) -> String {
        self.sender.clone()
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

    /// Swap the identity's credential to the enrolled X.509 cert chain (H5):
    /// keeps the same P-256 signer. Call after enrolling with the central PKI.
    /// The chain bytes are opaque to MLS; peers validate them against the root CA
    /// (see `group_members`). Groups already joined keep the old leaf until `update_certificate`.
    pub fn set_certificate(&mut self, cert_chain: &[u8]) -> Result<(), JsError> {
        let pubkey = self.signer()?.public().to_vec();
        self.cwk = Some(CredentialWithKey {
            credential: Credential::new(CredentialType::X509, cert_chain.to_vec()),
            signature_key: pubkey.into(),
        });
        Ok(())
    }

    /// The X.509 credential (cert chain, base64) of every member of a group, for
    /// client-side chain validation against the network root CA (H5-H7).
    pub fn member_certificates(&self, group_id: &[u8]) -> Result<Vec<String>, JsError> {
        let group = self.load_group(group_id)?;
        Ok(group
            .members()
            .filter_map(|m| x509_chain_b64(&m.credential))
            .collect())
    }

    /// Members as JSON `[{ "index", "sig_pub"(base64), "cert"(base64) }]`: the client holds every
    /// leaf's certificate to its `sig_pub`, maps a user (cert CN) to leaf indices for removal and
    /// knows its own leaf by its own `sig_pub`. Each device is its own leaf (H8).
    pub fn group_members(&self, group_id: &[u8]) -> Result<String, JsError> {
        let group = self.load_group(group_id)?;
        let members: Vec<MemberInfo> = group
            .members()
            .map(|m| MemberInfo {
                index: m.index.u32(),
                leaf: LeafInfo::new(&m.signature_key, &m.credential),
            })
            .collect();
        serde_json::to_string(&members).map_err(err)
    }

    /// Remove one or more leaves by index -> a single Commit (fan out via the DS).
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
        // Two-phase (DS-safe): stage only, caller submits the Commit, then merge_commit
        // on accept / clear_commit on refusal (see add_member).
        let commit = commit.tls_serialize_detached().map_err(err)?;
        self.keep_staged(group_id, &commit, None).map_err(err)?;
        Ok(commit)
    }

    fn signer(&self) -> Result<&SignatureKeyPair, JsError> {
        self.signer
            .as_ref()
            .ok_or_else(|| JsError::new("no identity"))
    }
    fn cwk(&self) -> Result<CredentialWithKey, JsError> {
        self.cwk.clone().ok_or_else(|| JsError::new("no identity"))
    }

    /// Parse a published KeyPackage and check what it says about itself: both signatures, the
    /// ciphersuite, and a lifetime that is running now and is short enough to accept (RFC 9420,
    /// section 7.3, leaves the maximum to the client; OpenMLS's is about three months). Who the
    /// credential belongs to is not checked here: the app holds the certificate chain to the CA.
    fn valid_key_package(&self, key_package: &[u8]) -> Result<KeyPackage, String> {
        let kp = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(text)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(text)?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(format!(
                "key package: wrong ciphersuite {:?}",
                kp.ciphersuite()
            ));
        }
        if !kp.life_time().has_acceptable_range() {
            return Err("key package: lifetime too long".into());
        }
        Ok(kp)
    }

    /// `{ "sig_pub"(base64), "cert"(base64) }` of a KeyPackage, for the app to check before it adds
    /// the device. Errors on a KeyPackage that is malformed, forged, expired or of another suite.
    pub fn key_package_info(&self, key_package: &[u8]) -> Result<String, JsError> {
        self.key_package_leaf(key_package).map_err(err)
    }

    /// Inner layer of `key_package_info`, unit-testable natively.
    fn key_package_leaf(&self, key_package: &[u8]) -> Result<String, String> {
        let kp = self.valid_key_package(key_package)?;
        let leaf = kp.leaf_node();
        serde_json::to_string(&LeafInfo::new(
            leaf.signature_key().as_slice(),
            leaf.credential(),
        ))
        .map_err(text)
    }

    /// MLS-3: `KeyPackageIn::validate` only checks a KeyPackage's self-signature, NOT that its
    /// credential is CA-issued. In a CA-backed group, one where THIS client is enrolled with an
    /// X.509 credential, a Basic (unverifiable) member could be minted by a malicious node for a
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
            .max_past_epochs(PAST_EPOCHS)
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
            .map_err(text)?
            .ok_or_else(|| "group not found".to_string())?;
        group
            .export_secret(
                self.provider.crypto(),
                CALL_SECRET_LABEL,
                context,
                CALL_SECRET_LEN,
            )
            .map(|secret| secret.as_ref().to_vec())
            .map_err(text)
    }

    /// Whether this client already holds the group (has joined / created it). Lets the
    /// UI show a "waiting to be admitted" state for a new device (H8) not yet added.
    pub fn has_group(&self, group_id: &[u8]) -> bool {
        // A group this device was removed from is kept stored but is no longer ours: the app treats it as absent, so
        // it asks to be added again.
        let gid = GroupId::from_slice(group_id);
        matches!(MlsGroup::load(self.provider.storage(), &gid), Ok(Some(group)) if group.is_active())
    }

    /// Erase one group and all that is stored for it: its secrets and keys (past epochs included), a staged Commit
    /// and the queued Welcomes. Other groups and the identity stay. Nothing happens for a group that isn't here.
    /// Persist with `export_state` afterwards.
    pub fn delete_group(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        self.erase_group(group_id).map_err(err)
    }

    /// Inner layer of `delete_group`, unit-testable natively.
    fn erase_group(&mut self, group_id: &[u8]) -> Result<(), String> {
        let gid = GroupId::from_slice(group_id);
        if let Some(mut group) = MlsGroup::load(self.provider.storage(), &gid).map_err(text)? {
            group.delete(self.provider.storage()).map_err(text)?;
        }
        for prefix in [STAGED_PREFIX, WELCOMES_PREFIX, PAST_KEYS_PREFIX] {
            self.provider.delete_record(prefix, group_id);
        }
        Ok(())
    }

    fn load_group(&self, group_id: &[u8]) -> Result<MlsGroup, JsError> {
        let gid = GroupId::from_slice(group_id);
        MlsGroup::load(self.provider.storage(), &gid)
            .map_err(err)?
            .ok_or_else(|| JsError::new("group not found"))
    }

    /// Add a member by their published KeyPackage: Commit + Welcome (+ ratchet tree).
    ///
    /// With `invitee` (the app's id of who is added) the Welcome also waits in the state once the Commit is merged,
    /// listed by `undelivered_welcomes` until `drop_welcome`: after a restart the add can't be staged again (the
    /// leaf is already in the group), so a Welcome that was never delivered would leave the member outside.
    pub fn add_member(
        &mut self,
        group_id: &[u8],
        key_package: &[u8],
        invitee: Option<String>,
    ) -> Result<AddResult, JsError> {
        let mut group = self.load_group(group_id)?;
        let kp = self.valid_key_package(key_package).map_err(err)?;
        // MLS-3: reject an unverifiable (non-X.509) member in a CA-backed group.
        self.require_verifiable_member(&kp).map_err(err)?;
        let (commit, welcome, _gi) = group
            .add_members(&self.provider, self.signer()?, &[kp])
            .map_err(err)?;
        // Two-phase (DS-safe): DON'T merge yet, the Delivery Service enforces one
        // Commit per epoch, so the caller submits `commit` first and only then calls
        // `merge_commit` (on accept) or `clear_commit` (on epoch conflict). Merging
        // eagerly would diverge our state from the group if another member's Commit won.
        let added = AddResult {
            commit: commit.tls_serialize_detached().map_err(err)?,
            welcome: welcome.tls_serialize_detached().map_err(err)?,
        };
        let invite = invitee.map(|user_id| Invite {
            user_id,
            welcome: encode(&added.welcome),
        });
        self.keep_staged(group_id, &added.commit, invite)
            .map_err(err)?;
        Ok(added)
    }

    /// Renew the certificate on this device's own leaf: a self-update Commit carrying the new X.509
    /// chain under the same signature key. Staged like `add_member`: submit the Commit, then
    /// `merge_commit` on accept or `clear_commit` on an epoch conflict. The client's stored
    /// credential changes at once (as with `set_certificate`), whatever the DS answers, so later
    /// KeyPackages and groups carry the new chain.
    pub fn update_certificate(
        &mut self,
        group_id: &[u8],
        cert_chain: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let mut group = self.load_group(group_id)?;
        self.set_certificate(cert_chain)?;
        let parameters = LeafNodeParameters::builder()
            .with_credential_with_key(self.cwk()?)
            .build();
        let commit = group
            .self_update(&self.provider, self.signer()?, parameters)
            .map_err(err)?
            .into_commit()
            .tls_serialize_detached()
            .map_err(err)?;
        self.keep_staged(group_id, &commit, None).map_err(err)?;
        Ok(commit)
    }

    fn keep_staged(
        &self,
        group_id: &[u8],
        commit: &[u8],
        invite: Option<Invite>,
    ) -> Result<(), String> {
        let record = StagedRecord {
            commit: encode(commit),
            invite,
        };
        self.provider.put_record(STAGED_PREFIX, group_id, &record)
    }

    /// The staged record of a group, while OpenMLS still holds the pending Commit it describes.
    fn staged(&self, group: &MlsGroup) -> Result<Option<StagedRecord>, String> {
        if group.pending_commit().is_none() {
            return Ok(None);
        }
        self.provider
            .record(STAGED_PREFIX, group.group_id().as_slice())
    }

    /// The Commit staged for a group and neither merged nor cleared yet, `None` when there is none. A client that
    /// restarted, or never heard the delivery service's answer, holds it against the service's log or sends these
    /// bytes again: `process` merges it when it is read back, and drops it when another member's Commit is.
    pub fn pending_commit(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>, JsError> {
        let group = self.load_group(group_id)?;
        self.pending_bytes(&group).map_err(err)
    }

    /// Inner layer of `pending_commit`, unit-testable natively.
    fn pending_bytes(&self, group: &MlsGroup) -> Result<Option<Vec<u8>>, String> {
        self.staged(group)?
            .map(|record| {
                base64::engine::general_purpose::STANDARD
                    .decode(record.commit)
                    .map_err(text)
            })
            .transpose()
    }

    /// Merge our own pending Commit once the DS accepted it (two-phase step 2, accept).
    pub fn merge_commit(&mut self, group_id: &[u8]) -> Result<(), JsError> {
        let mut group = self.load_group(group_id)?;
        self.merge_own(&mut group).map_err(|e| JsError::new(&e))
    }

    /// Merge the pending Commit, and queue the Welcome of an add with the tree it was made for.
    fn merge_own(&mut self, group: &mut MlsGroup) -> Result<(), String> {
        let group_id = group.group_id().as_slice().to_vec();
        let invite = self.staged(group)?.and_then(|record| record.invite);
        let ending = EpochKeys::of(group);
        group.merge_pending_commit(&self.provider).map_err(text)?;
        if let Some(Invite { user_id, welcome }) = invite {
            let tree = group
                .export_ratchet_tree()
                .tls_serialize_detached()
                .map_err(text)?;
            let mut waiting = self.waiting_welcomes(&group_id)?;
            waiting.push(WaitingWelcome {
                user_id,
                welcome,
                tree: encode(&tree),
            });
            self.provider
                .put_record(WELCOMES_PREFIX, &group_id, &waiting)?;
        }
        self.provider.delete_record(STAGED_PREFIX, &group_id);
        // Last, so that a failure here can't lose the Welcome of the add just merged.
        self.keep_past_keys(group, ending)
    }

    /// Note the leaf keys of an epoch a merge has just ended, for as many epochs as OpenMLS keeps message keys.
    fn keep_past_keys(&self, group: &MlsGroup, ended: EpochKeys) -> Result<(), String> {
        let group_id = group.group_id().as_slice();
        // The Commit removed this device: the group opens nothing from here on.
        if !group.is_active() {
            self.provider.delete_record(PAST_KEYS_PREFIX, group_id);
            return Ok(());
        }
        // Merging with nothing staged moves no epoch, and must not push an older one out of the window.
        if group.epoch().as_u64() == ended.epoch {
            return Ok(());
        }
        let mut past: Vec<EpochKeys> = self
            .provider
            .record(PAST_KEYS_PREFIX, group_id)?
            .unwrap_or_default();
        past.push(ended);
        past.drain(..past.len().saturating_sub(PAST_EPOCHS));
        self.provider.put_record(PAST_KEYS_PREFIX, group_id, &past)
    }

    /// `Decoded::sender` of the leaf that signed a message of `epoch` (the current one or a past one still open),
    /// with the credential MLS authenticated it by.
    fn sender_at(
        &self,
        group: &MlsGroup,
        epoch: u64,
        leaf: LeafNodeIndex,
        credential: &Credential,
    ) -> Result<String, String> {
        let epochs = if epoch == group.epoch().as_u64() {
            vec![EpochKeys::of(group)]
        } else {
            self.provider
                .record(PAST_KEYS_PREFIX, group.group_id().as_slice())?
                .unwrap_or_default()
        };
        let key = epochs
            .into_iter()
            .find(|e| e.epoch == epoch)
            .and_then(|mut e| e.keys.remove(&leaf.u32()))
            .ok_or_else(|| "the sender's signature key is unknown".to_string())?;
        sender_json(leaf, key, credential)
    }

    fn waiting_welcomes(&self, group_id: &[u8]) -> Result<Vec<WaitingWelcome>, String> {
        Ok(self
            .provider
            .record(WELCOMES_PREFIX, group_id)?
            .unwrap_or_default())
    }

    /// The Welcomes of accepted adds still to be delivered, oldest first, as JSON
    /// `[{ "userId", "welcome"(base64), "tree"(base64) }]`.
    pub fn undelivered_welcomes(&self, group_id: &[u8]) -> Result<String, JsError> {
        self.welcomes_json(group_id).map_err(err)
    }

    /// Inner layer of `undelivered_welcomes`, unit-testable natively.
    fn welcomes_json(&self, group_id: &[u8]) -> Result<String, String> {
        serde_json::to_string(&self.waiting_welcomes(group_id)?).map_err(text)
    }

    /// Forget a queued Welcome (the base64 `welcome` of the list): delivered, or refused for good.
    pub fn drop_welcome(&mut self, group_id: &[u8], welcome: &str) -> Result<(), JsError> {
        self.forget_welcome(group_id, welcome).map_err(err)
    }

    /// Inner layer of `drop_welcome`, unit-testable natively.
    fn forget_welcome(&mut self, group_id: &[u8], welcome: &str) -> Result<(), String> {
        let mut waiting = self.waiting_welcomes(group_id)?;
        waiting.retain(|w| w.welcome != welcome);
        self.provider
            .put_record(WELCOMES_PREFIX, group_id, &waiting)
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
            .map_err(err)?;
        self.provider.delete_record(STAGED_PREFIX, group_id);
        Ok(())
    }

    /// Join a group from a Welcome (+ the group's ratchet tree). Returns group id.
    pub fn join(&mut self, welcome: &[u8], ratchet_tree: &[u8]) -> Result<Vec<u8>, JsError> {
        self.join_group(welcome, ratchet_tree)
            .map_err(|e| JsError::new(&e))
    }

    /// Inner layer of `join`, unit-testable natively (a `JsError` panics off-wasm).
    fn join_group(&mut self, welcome: &[u8], ratchet_tree: &[u8]) -> Result<Vec<u8>, String> {
        let welcome_in = MlsMessageIn::tls_deserialize_exact(welcome).map_err(text)?;
        let welcome = match welcome_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err("not a welcome".into()),
        };
        let rt = RatchetTreeIn::tls_deserialize_exact(ratchet_tree).map_err(text)?;
        let config = MlsGroupJoinConfig::builder()
            .max_past_epochs(PAST_EPOCHS)
            .build();
        let builder = StagedWelcome::build_from_welcome(&self.provider, &config, welcome)
            .map_err(text)?
            .with_ratchet_tree(rt);
        // A device that was removed (it was offline past its certificate, or failed a check) still stores the old
        // group, which would refuse the Welcome that adds it back. Only that copy is replaced: a group this device is
        // still a member of keeps refusing a second Welcome.
        let gid = builder
            .processed_welcome()
            .unverified_group_info()
            .group_id()
            .clone();
        let removed = matches!(
            MlsGroup::load(self.provider.storage(), &gid),
            Ok(Some(old)) if !old.is_active()
        );
        let builder = if removed {
            // Welcomes queued by the old copy join a group this device was since removed from.
            self.provider.delete_record(WELCOMES_PREFIX, gid.as_slice());
            builder.replace_old_group()
        } else {
            builder
        };
        let group = builder
            .build()
            .map_err(text)?
            .into_group(&self.provider)
            .map_err(text)?;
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
        self.process_message(group_id, message)
            .map_err(|e| JsError::new(&e))
    }

    /// Inner layer of `process`, unit-testable natively (a `JsError` panics off-wasm).
    fn process_message(&mut self, group_id: &[u8], message: &[u8]) -> Result<Decoded, String> {
        let gid = GroupId::from_slice(group_id);
        let mut group = MlsGroup::load(self.provider.storage(), &gid)
            .map_err(text)?
            .ok_or_else(|| "group not found".to_string())?;
        // My own staged Commit read back from the delivery service: it was accepted. OpenMLS can't decrypt what this
        // client encrypted, so it is told apart by its bytes.
        if self.pending_bytes(&group)?.as_deref() == Some(message) {
            let sender = self.sender_at(
                &group,
                group.epoch().as_u64(),
                group.own_leaf_index(),
                group.credential().map_err(text)?,
            )?;
            self.merge_own(&mut group)?;
            return Ok(Decoded {
                kind: "commit".into(),
                content: vec![],
                sender,
            });
        }
        let msg_in = MlsMessageIn::tls_deserialize_exact(message).map_err(text)?;
        let protocol = msg_in.try_into_protocol_message().map_err(text)?;
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(text)?;
        // An external Commit would let its author join without being added by anyone, which this protocol has no
        // place for; external proposals are refused with it.
        let Sender::Member(leaf) = *processed.sender() else {
            return Err("unexpected MLS message from outside the group".into());
        };
        let epoch = processed.epoch().as_u64();
        let credential = processed.credential().clone();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Decoded {
                kind: "application".into(),
                content: app.into_bytes(),
                sender: self.sender_at(&group, epoch, leaf, &credential)?,
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Read before the merge: a Commit is signed by the committer's leaf as it was until now.
                let sender = self.sender_at(&group, epoch, leaf, &credential)?;
                let ending = EpochKeys::of(&group);
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(text)?;
                // Another member's Commit took the epoch: merging it discarded the one staged here.
                self.provider.delete_record(STAGED_PREFIX, group_id);
                self.keep_past_keys(&group, ending)?;
                Ok(Decoded {
                    kind: "commit".into(),
                    content: vec![],
                    sender,
                })
            }
            // MLS-7: the app's DS protocol only ever exchanges application messages + self-contained
            // Commits (add_member/remove_members). A bare Proposal / external-join proposal (or any
            // other content) is unexpected and was previously swallowed as "other", reject it loudly
            // so a misbehaving or incompatible peer is surfaced instead of silently dropped.
            _ => Err(
                "unexpected MLS message (protocol carries application messages + full commits only)".into(),
            ),
        }
    }
}

/// The MLS ciphersuite code this engine speaks (the app checks it against the protocol it expects).
#[wasm_bindgen]
pub fn ciphersuite() -> u16 {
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

        let add = alice.add_member(&gid, &kp, None).unwrap();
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

        // Alice adds Bob: Commit + Welcome, then accepts (two-phase) + exports the tree.
        let add = alice.add_member(&gid, &bob_kp, None).unwrap();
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

        // Alice2 (reloaded): Bob application message decrypts.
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
        let add = alice.add_member(&gid, &bob_kp, None).unwrap();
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

        // Remove Bob: a non-empty Commit; accept it (two-phase), roster drops to 1.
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
    fn a_removed_device_joins_again() {
        let (mut alice, _alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let index_of_bob = || -> u32 {
            let members: Vec<serde_json::Value> =
                serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
            members
                .iter()
                .find(|m| m["sig_pub"] == b64(&bob_pub))
                .unwrap()["index"]
                .as_u64()
                .unwrap() as u32
        };
        let bob_index = index_of_bob();

        // Removed: the stored copy no longer counts, and the next Welcome replaces it.
        let removal = alice.remove_members(&gid, vec![bob_index]).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process_message(&gid, &removal).unwrap();
        assert!(!bob.has_group(&gid));
        assert!(alice.has_group(&gid));

        let kp = bob.create_key_package().unwrap();
        let add = alice.add_member(&gid, &kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.join_group(&add.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();
        assert!(bob.has_group(&gid));
        let ct = alice.encrypt(&gid, b"welcome back").unwrap();
        assert_eq!(
            bob.process_message(&gid, &ct).unwrap().content(),
            b"welcome back"
        );
    }

    #[test]
    fn corrupt_state_fails_loud() {
        // MLS-2: a corrupt blob must ERROR (so the constructor propagates it and the caller
        // re-provisions), not silently start on a half-loaded store. Tested at the Provider layer,
        // which returns Result<_, String>: the public constructor wraps this in a JsError, whose
        // construction panics off-wasm, so the Err path can only be exercised natively here.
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

        // Dev path: an unenrolled (Basic) admin has no CA, Basic members are still allowed.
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
        let add = alice.add_member(&gid, &bob_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome, &tree).unwrap();

        // Same epoch + same call, both members derive the identical 32-byte key.
        let a1 = alice.call_secret(&gid, b"call-1").unwrap();
        let b1 = bob.call_secret(&gid, b"call-1").unwrap();
        assert_eq!(a1.len(), 32);
        assert_eq!(a1, b1);
        // Another call in the same epoch gets a different key.
        assert_ne!(a1, alice.call_secret(&gid, b"call-2").unwrap());

        // A Commit (here: Carol joins) moves the group to a new epoch and a different key.
        let mut carol = MlsClient::new(None).unwrap();
        carol.create_identity("carol").unwrap();
        let carol_kp = carol.create_key_package().unwrap();
        let add2 = alice.add_member(&gid, &carol_kp, None).unwrap();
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

    fn members(client: &MlsClient, gid: &[u8]) -> Vec<serde_json::Value> {
        serde_json::from_str(&client.group_members(gid).unwrap()).unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// The `cert` of the leaf whose `sig_pub` is this key.
    fn cert_of(client: &MlsClient, gid: &[u8], sig_pub: &[u8]) -> String {
        let leaf = members(client, gid)
            .into_iter()
            .find(|m| m["sig_pub"] == b64(sig_pub))
            .expect("member with this signature key");
        leaf["cert"].as_str().unwrap().to_string()
    }

    /// Alice and Bob, both certificated, in one group at epoch 1.
    fn certificated_pair() -> (MlsClient, Vec<u8>, MlsClient, Vec<u8>, Vec<u8>) {
        let mut alice = MlsClient::new(None).unwrap();
        let alice_pub = alice.create_identity("alice").unwrap();
        alice.set_certificate(b"cert-alice-1").unwrap();
        let gid = alice.create_group(None).unwrap();

        let mut bob = MlsClient::new(None).unwrap();
        let bob_pub = bob.create_identity("bob").unwrap();
        bob.set_certificate(b"cert-bob-1").unwrap();
        let kp = bob.create_key_package().unwrap();

        let add = alice.add_member(&gid, &kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.join(&add.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();
        (alice, alice_pub, bob, bob_pub, gid)
    }

    /// What `create_key_package` builds, with the suite and lifetime chosen by the test.
    fn custom_key_package(client: &MlsClient, suite: Ciphersuite, lifetime: Lifetime) -> Vec<u8> {
        KeyPackage::builder()
            .leaf_node_capabilities(Capabilities::new(
                None,
                Some(&[suite]),
                None,
                None,
                Some(&[CredentialType::Basic, CredentialType::X509]),
            ))
            .key_package_lifetime(lifetime)
            .build(
                suite,
                &client.provider,
                client.signer.as_ref().unwrap(),
                client.cwk.clone().unwrap(),
            )
            .unwrap()
            .key_package()
            .tls_serialize_detached()
            .unwrap()
    }

    #[test]
    fn sig_pub_is_the_signers_uncompressed_p256_point() {
        let (alice, alice_pub, bob, bob_pub, gid) = certificated_pair();
        // The certificate is issued for these bytes (`p256Pub`): 0x04 || X || Y.
        assert_eq!(alice_pub.len(), 65);
        assert_eq!(alice_pub[0], 0x04);
        for client in [&alice, &bob] {
            assert_eq!(cert_of(client, &gid, &alice_pub), b64(b"cert-alice-1"));
            assert_eq!(cert_of(client, &gid, &bob_pub), b64(b"cert-bob-1"));
        }
        assert_eq!(members(&alice, &gid)[0]["index"], 0);
    }

    #[test]
    fn a_reloaded_identity_keeps_the_same_sig_pub() {
        let mut alice = MlsClient::new(None).unwrap();
        let alice_pub = alice.create_identity("alice").unwrap();
        let state = alice.export_state().unwrap();
        let mut restored = MlsClient::new(Some(state.into_boxed_slice())).unwrap();
        restored.load_identity("alice", &alice_pub).unwrap();
        restored.set_certificate(b"cert-alice-1").unwrap();
        let gid = restored.create_group(None).unwrap();
        assert_eq!(cert_of(&restored, &gid, &alice_pub), b64(b"cert-alice-1"));
    }

    #[test]
    fn key_package_info_reports_the_signature_key_and_certificate() {
        let mut bob = MlsClient::new(None).unwrap();
        let bob_pub = bob.create_identity("bob").unwrap();
        let basic = bob.create_key_package().unwrap();
        bob.set_certificate(b"cert-bob-1").unwrap();
        let certificated = bob.create_key_package().unwrap();

        let (alice, _gid) = alice_with_group(None);
        for (kp, cert) in [(basic, String::new()), (certificated, b64(b"cert-bob-1"))] {
            let info: serde_json::Value =
                serde_json::from_str(&alice.key_package_info(&kp).unwrap()).unwrap();
            assert_eq!(
                info,
                serde_json::json!({ "sig_pub": b64(&bob_pub), "cert": cert })
            );
        }
    }

    #[test]
    fn key_package_info_refuses_forged_expired_overlong_and_foreign_suite() {
        let (bob, kp) = bob_key_package("bob", Some(b"cert-bob-1"));
        let (alice, _gid) = alice_with_group(None);
        let refusal = |kp: &[u8]| alice.key_package_leaf(kp).unwrap_err();

        assert!(alice.key_package_leaf(b"not a key package").is_err());

        // Forged: a flipped bit in the outer signature (the last field).
        let mut forged = kp.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(refusal(&forged).contains("InvalidSignature"));

        // Forged: another certificate spliced over the signed one.
        let mut spliced = kp;
        let at = spliced
            .windows(10)
            .position(|w| w == b"cert-bob-1")
            .unwrap();
        spliced[at..at + 10].copy_from_slice(b"cert-eve-1");
        assert!(refusal(&spliced).contains("InvalidLeafNodeSignature"));

        let expired = custom_key_package(&bob, CIPHERSUITE, Lifetime::init(1, 2));
        assert!(refusal(&expired).contains("Expired"));

        let overlong = custom_key_package(&bob, CIPHERSUITE, Lifetime::new(60 * 60 * 24 * 365));
        assert_eq!(refusal(&overlong), "key package: lifetime too long");

        let classical = custom_key_package(
            &bob,
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            Lifetime::default(),
        );
        assert!(refusal(&classical).contains("wrong ciphersuite"));
    }

    #[test]
    fn a_message_from_a_recent_epoch_still_opens_after_a_commit() {
        let (mut alice, _alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let renew = |alice: &mut MlsClient, bob: &mut MlsClient, tag: String| {
            let commit = alice.update_certificate(&gid, tag.as_bytes()).unwrap();
            alice.merge_commit(&gid).unwrap();
            bob.process_message(&gid, &commit).unwrap();
        };
        let mut late = Vec::new();
        for n in 0..PAST_EPOCHS {
            late.push(
                bob.encrypt(&gid, format!("before commit {n}").as_bytes())
                    .unwrap(),
            );
            renew(&mut alice, &mut bob, format!("cert-alice-{n}"));
        }
        for (n, ct) in late.iter().enumerate() {
            let opened = alice.process_message(&gid, ct).unwrap();
            assert_eq!(opened.content(), format!("before commit {n}").as_bytes());
            // The oldest of them is PAST_EPOCHS epochs back and is still attributed.
            assert_eq!(sender(&opened), x509_sender(1, &bob_pub, b"cert-bob-1"));
        }

        // One epoch further back than the window: gone, as it should be.
        let too_old = bob.encrypt(&gid, b"too old").unwrap();
        for n in 0..=PAST_EPOCHS {
            renew(&mut alice, &mut bob, format!("cert-alice-x{n}"));
        }
        assert!(alice.process_message(&gid, &too_old).is_err());
        // Merging its own Commits and another member's, each side notes no more epochs than it can open.
        for client in [&alice, &bob] {
            let noted = past_keys(client, &gid).unwrap();
            assert_eq!(noted.len(), PAST_EPOCHS);
            let last = client.group_epoch(&gid).unwrap() as u64 - 1;
            assert_eq!(noted.last().unwrap().epoch, last);
        }
    }

    #[test]
    fn update_certificate_is_seen_by_the_other_members() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();

        // The group creator renews.
        let commit = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        // Staged only: nothing changes until the DS accepts.
        assert_eq!(cert_of(&alice, &gid, &alice_pub), b64(b"cert-alice-1"));
        alice.merge_commit(&gid).unwrap();
        assert_eq!(bob.process(&gid, &commit).unwrap().kind(), "commit");
        for client in [&alice, &bob] {
            assert_eq!(client.group_epoch(&gid).unwrap(), 2.0);
            assert_eq!(cert_of(client, &gid, &alice_pub), b64(b"cert-alice-2"));
            assert_eq!(cert_of(client, &gid, &bob_pub), b64(b"cert-bob-1"));
        }

        // An added member renews too.
        let commit = bob.update_certificate(&gid, b"cert-bob-2").unwrap();
        bob.merge_commit(&gid).unwrap();
        alice.process(&gid, &commit).unwrap();
        assert_eq!(cert_of(&alice, &gid, &bob_pub), b64(b"cert-bob-2"));

        // Messages flow in the new epoch, and later KeyPackages carry the new chain.
        let ct = bob.encrypt(&gid, b"renewed").unwrap();
        assert_eq!(alice.process(&gid, &ct).unwrap().content(), b"renewed");
        let kp = bob.create_key_package().unwrap();
        let info: serde_json::Value =
            serde_json::from_str(&alice.key_package_info(&kp).unwrap()).unwrap();
        assert_eq!(info["cert"], b64(b"cert-bob-2"));

        // A newcomer joins the updated tree.
        let (mut carol, carol_kp) = bob_key_package("carol", Some(b"cert-carol-1"));
        let add = alice.add_member(&gid, &carol_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        carol
            .join(&add.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();
        assert_eq!(cert_of(&carol, &gid, &alice_pub), b64(b"cert-alice-2"));
        assert_eq!(cert_of(&carol, &gid, &bob_pub), b64(b"cert-bob-2"));
    }

    #[test]
    fn update_certificate_puts_a_certificate_on_a_basic_leaf() {
        let (mut alice, gid) = alice_with_group(None);
        alice.update_certificate(&gid, b"cert-alice-1").unwrap();
        alice.merge_commit(&gid).unwrap();
        assert_eq!(
            alice.member_certificates(&gid).unwrap(),
            vec![b64(b"cert-alice-1")]
        );
    }

    #[test]
    fn a_rejected_certificate_update_is_cleared_and_retried() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();

        // Both renew in epoch 1; the DS takes Bob's Commit.
        alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        let winner = bob.update_certificate(&gid, b"cert-bob-2").unwrap();
        bob.merge_commit(&gid).unwrap();
        alice.clear_commit(&gid).unwrap();
        alice.process(&gid, &winner).unwrap();
        assert_eq!(cert_of(&alice, &gid, &bob_pub), b64(b"cert-bob-2"));
        assert_eq!(cert_of(&alice, &gid, &alice_pub), b64(b"cert-alice-1"));

        let retry = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process(&gid, &retry).unwrap();
        assert_eq!(cert_of(&bob, &gid, &alice_pub), b64(b"cert-alice-2"));
        assert_eq!(bob.group_epoch(&gid).unwrap(), 3.0);
    }

    #[test]
    fn ciphersuite_is_the_hybrid_post_quantum_suite() {
        // MLS_128_MLKEM768P256_AES128GCM_SHA256_P256 = 0x0012 (draft-ietf-mls-pq-ciphersuites).
        assert_eq!(ciphersuite(), 0x0012);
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
        let add = alice.add_member(&gid, &kp, None).unwrap();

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
        alice.add_member(&gid, &kp, None).unwrap();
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
        alice.add_member(&gid, &bob_kp, None).unwrap();

        // DS rejected the commit: drop it; the epoch and roster are unchanged.
        alice.clear_commit(&gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);
        let members: Vec<serde_json::Value> =
            serde_json::from_str(&alice.group_members(&gid).unwrap()).unwrap();
        assert_eq!(members.len(), 1);

        // The group is usable again: a fresh add + merge advances the epoch with 2 members.
        let (_carol, carol_kp) = bob_key_package("carol", None);
        alice.add_member(&gid, &carol_kp, None).unwrap();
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
        let add = alice.add_member(&gid, &kp, None).unwrap();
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
        let add = alice.add_member(&gid, &bob_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        let tree = alice.export_tree(&gid).unwrap();
        bob.join(&add.welcome(), &tree).unwrap();

        // Carol joins via a Commit that Bob processes: kind "commit", epoch advances.
        let (_carol, carol_kp) = bob_key_package("carol", None);
        let add2 = alice.add_member(&gid, &carol_kp, None).unwrap();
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

    /// The client as it comes back after a restart: its exported state and nothing held in memory.
    fn restarted(client: &MlsClient, name: &str, sig_pub: &[u8]) -> MlsClient {
        let state = client.export_state().unwrap();
        let mut again = MlsClient::new(Some(state.into_boxed_slice())).unwrap();
        again.load_identity(name, sig_pub).unwrap();
        again
    }

    fn pending(client: &MlsClient, gid: &[u8]) -> Option<Vec<u8>> {
        client.pending_commit(gid).unwrap()
    }

    fn welcomes(client: &MlsClient, gid: &[u8]) -> Vec<serde_json::Value> {
        serde_json::from_str(&client.undelivered_welcomes(gid).unwrap()).unwrap()
    }

    /// Join from a queued Welcome, as the invitee does with what the delivery service hands over.
    fn join_queued(joiner: &mut MlsClient, queued: &serde_json::Value) {
        let bytes = |field: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(queued[field].as_str().unwrap())
                .unwrap()
        };
        joiner
            .join_group(&bytes("welcome"), &bytes("tree"))
            .unwrap();
    }

    fn says(from: &mut MlsClient, to: &mut MlsClient, gid: &[u8], line: &str) {
        let ct = from.encrypt(gid, line.as_bytes()).unwrap();
        assert_eq!(
            to.process_message(gid, &ct).unwrap().content(),
            line.as_bytes()
        );
    }

    /// Alice with a staged, unmerged add of Bob that names him as the invitee.
    fn alice_adding_bob() -> (MlsClient, Vec<u8>, MlsClient, Vec<u8>, Vec<u8>) {
        let mut alice = MlsClient::new(None).unwrap();
        let alice_pub = alice.create_identity("alice").unwrap();
        let gid = alice.create_group(None).unwrap();
        let (bob, kp) = bob_key_package("bob", None);
        let add = alice.add_member(&gid, &kp, Some("bob-id".into())).unwrap();
        (alice, alice_pub, bob, gid, add.commit)
    }

    #[test]
    fn a_staged_commit_is_merged_after_a_restart() {
        let (alice, alice_pub, mut bob, gid, commit) = alice_adding_bob();
        let mut alice = restarted(&alice, "alice", &alice_pub);

        assert_eq!(pending(&alice, &gid), Some(commit));
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);
        assert!(welcomes(&alice, &gid).is_empty());

        alice.merge_commit(&gid).unwrap();
        assert_eq!(pending(&alice, &gid), None);
        assert_eq!(alice.group_epoch(&gid).unwrap(), 1.0);
        let queued = welcomes(&alice, &gid);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0]["userId"], "bob-id");
        join_queued(&mut bob, &queued[0]);
        says(&mut alice, &mut bob, &gid, "after the restart");
    }

    #[test]
    fn a_staged_commit_is_cleared_after_a_restart() {
        let (alice, alice_pub, _bob, gid, _commit) = alice_adding_bob();
        let mut alice = restarted(&alice, "alice", &alice_pub);

        alice.clear_commit(&gid).unwrap();
        assert_eq!(pending(&alice, &gid), None);
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);
        assert_eq!(members(&alice, &gid).len(), 1);
        assert!(welcomes(&alice, &gid).is_empty());

        // Nothing is left staged: the next Commit goes through.
        let (_carol, carol_kp) = bob_key_package("carol", None);
        alice.add_member(&gid, &carol_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 1.0);
        // An add that named no invitee queues nothing.
        assert!(welcomes(&alice, &gid).is_empty());
    }

    #[test]
    fn my_own_commit_read_back_is_merged() {
        let (alice, alice_pub, mut bob, gid, commit) = alice_adding_bob();
        let mut alice = restarted(&alice, "alice", &alice_pub);

        assert_eq!(
            alice.process_message(&gid, &commit).unwrap().kind(),
            "commit"
        );
        assert_eq!(pending(&alice, &gid), None);
        assert_eq!(alice.group_epoch(&gid).unwrap(), 1.0);
        join_queued(&mut bob, &welcomes(&alice, &gid)[0]);
        says(&mut bob, &mut alice, &gid, "hello");

        // Read a second time it is an old message, not a second merge.
        assert!(alice.process_message(&gid, &commit).is_err());
        assert_eq!(welcomes(&alice, &gid).len(), 1);
    }

    #[test]
    fn a_staged_removal_and_renewal_are_recognised_when_read_back() {
        let (alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let mut alice = alice;

        let renewal = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        let mut alice = restarted(&alice, "alice", &alice_pub);
        assert_eq!(pending(&alice, &gid), Some(renewal.clone()));
        alice.process_message(&gid, &renewal).unwrap();
        bob.process_message(&gid, &renewal).unwrap();
        assert_eq!(cert_of(&bob, &gid, &alice_pub), b64(b"cert-alice-2"));

        let bob_index = members(&alice, &gid)
            .iter()
            .find(|m| m["sig_pub"] == b64(&bob_pub))
            .unwrap()["index"]
            .as_u64()
            .unwrap() as u32;
        let removal = alice.remove_members(&gid, vec![bob_index]).unwrap();
        let mut alice = restarted(&alice, "alice", &alice_pub);
        assert_eq!(pending(&alice, &gid), Some(removal.clone()));
        alice.process_message(&gid, &removal).unwrap();
        assert_eq!(members(&alice, &gid).len(), 1);
        assert_eq!(alice.group_epoch(&gid).unwrap(), 3.0);
    }

    #[test]
    fn another_members_commit_drops_the_staged_one() {
        let (mut alice, alice_pub, mut bob, _bob_pub, gid) = certificated_pair();
        let (_carol, carol_kp) = bob_key_package("carol", Some(b"cert-carol-1"));
        alice
            .add_member(&gid, &carol_kp, Some("carol-id".into()))
            .unwrap();
        let winner = bob.update_certificate(&gid, b"cert-bob-2").unwrap();
        bob.merge_commit(&gid).unwrap();

        let mut alice = restarted(&alice, "alice", &alice_pub);
        assert_eq!(
            alice.process_message(&gid, &winner).unwrap().kind(),
            "commit"
        );

        assert_eq!(pending(&alice, &gid), None);
        assert_eq!(members(&alice, &gid).len(), 2);
        assert!(welcomes(&alice, &gid).is_empty());
        says(&mut alice, &mut bob, &gid, "same epoch again");
        // The dropped add can be staged again on the winner.
        alice.add_member(&gid, &carol_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 3.0);
    }

    #[test]
    fn queued_welcomes_survive_a_restart_until_dropped() {
        let (mut alice, alice_pub, mut bob, gid, _commit) = alice_adding_bob();
        alice.merge_commit(&gid).unwrap();
        let (mut carol, carol_kp) = bob_key_package("carol", None);
        alice
            .add_member(&gid, &carol_kp, Some("carol-id".into()))
            .unwrap();
        alice.merge_commit(&gid).unwrap();

        let mut alice = restarted(&alice, "alice", &alice_pub);
        let queued = welcomes(&alice, &gid);
        assert_eq!(
            [&queued[0]["userId"], &queued[1]["userId"]],
            ["bob-id", "carol-id"]
        );
        // Each tree belongs to its own epoch, so the earlier invitee still joins after the later add.
        join_queued(&mut bob, &queued[0]);
        join_queued(&mut carol, &queued[1]);
        assert_eq!(bob.group_epoch(&gid).unwrap(), 1.0);
        assert_eq!(carol.group_epoch(&gid).unwrap(), 2.0);

        alice
            .drop_welcome(&gid, queued[0]["welcome"].as_str().unwrap())
            .unwrap();
        assert_eq!(welcomes(&alice, &gid), [queued[1].clone()]);
    }

    #[test]
    fn a_device_that_joins_again_forgets_the_welcomes_of_its_old_copy() {
        let (mut alice, _alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let (_carol, carol_kp) = bob_key_package("carol", Some(b"cert-carol-1"));
        let add = bob
            .add_member(&gid, &carol_kp, Some("carol-id".into()))
            .unwrap();
        bob.merge_commit(&gid).unwrap();
        alice.process_message(&gid, &add.commit).unwrap();

        let bob_index = members(&alice, &gid)
            .iter()
            .find(|m| m["sig_pub"] == b64(&bob_pub))
            .unwrap()["index"]
            .as_u64()
            .unwrap() as u32;
        let removal = alice.remove_members(&gid, vec![bob_index]).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process_message(&gid, &removal).unwrap();
        assert_eq!(welcomes(&bob, &gid).len(), 1);

        let kp = bob.create_key_package().unwrap();
        let again = alice.add_member(&gid, &kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.join_group(&again.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();
        assert!(welcomes(&bob, &gid).is_empty());
    }

    fn sender(decoded: &Decoded) -> serde_json::Value {
        serde_json::from_str(&decoded.sender()).unwrap()
    }

    /// The sender entry of a certificated leaf.
    fn x509_sender(index: u32, sig_pub: &[u8], cert: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "index": index,
            "sig_pub": b64(sig_pub),
            "cert": b64(cert),
            "credential_type": "x509",
            "identity": "",
        })
    }

    fn past_keys(client: &MlsClient, gid: &[u8]) -> Option<Vec<EpochKeys>> {
        client.provider.record(PAST_KEYS_PREFIX, gid).unwrap()
    }

    fn leaf_index(client: &MlsClient, gid: &[u8], sig_pub: &[u8]) -> u32 {
        members(client, gid)
            .iter()
            .find(|m| m["sig_pub"] == b64(sig_pub))
            .expect("member with this signature key")["index"]
            .as_u64()
            .unwrap() as u32
    }

    #[test]
    fn an_application_message_names_its_sender() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();

        let ct = alice.encrypt(&gid, b"from alice").unwrap();
        let decoded = bob.process(&gid, &ct).unwrap();
        assert_eq!(
            sender(&decoded),
            x509_sender(0, &alice_pub, b"cert-alice-1")
        );
        // The same fields a `group_members` entry has, so the app judges both with one check.
        let listed = &members(&bob, &gid)[0];
        for field in ["index", "sig_pub", "cert"] {
            assert_eq!(sender(&decoded)[field], listed[field]);
        }

        let ct = bob.encrypt(&gid, b"from bob").unwrap();
        let decoded = alice.process(&gid, &ct).unwrap();
        assert_eq!(sender(&decoded), x509_sender(1, &bob_pub, b"cert-bob-1"));
    }

    #[test]
    fn a_basic_sender_is_named_by_its_identity() {
        let (mut alice, gid) = alice_with_group(None);
        let (mut bob, kp) = bob_key_package("bob-phone", None);
        let add = alice.add_member(&gid, &kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.join(&add.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();

        let ct = bob.encrypt(&gid, b"hi").unwrap();
        let from = sender(&alice.process(&gid, &ct).unwrap());
        assert_eq!(from["index"], 1);
        assert_eq!(from["credential_type"], "basic");
        assert_eq!(from["identity"], b64(b"bob-phone"));
        assert_eq!(from["cert"], "");
        assert_eq!(from["sig_pub"], members(&alice, &gid)[1]["sig_pub"]);
    }

    #[test]
    fn a_credential_of_another_type_is_not_passed_off_as_a_name() {
        let credential = Credential::new(CredentialType::Other(0xff00), b"mallory".to_vec());
        let from: serde_json::Value = serde_json::from_str(
            &sender_json(LeafNodeIndex::new(3), b64(b"key"), &credential).unwrap(),
        )
        .unwrap();
        assert_eq!(from["credential_type"], "other");
        assert_eq!(from["identity"], "");
        assert_eq!(from["cert"], "");
    }

    #[test]
    fn a_commit_names_the_committer_as_its_leaf_was_when_it_signed() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();

        // A member who is not the creator commits.
        let (_carol, carol_kp) = bob_key_package("carol", Some(b"cert-carol-1"));
        let add = bob.add_member(&gid, &carol_kp, None).unwrap();
        bob.merge_commit(&gid).unwrap();
        let decoded = alice.process(&gid, &add.commit).unwrap();
        assert_eq!(sender(&decoded), x509_sender(1, &bob_pub, b"cert-bob-1"));

        // A renewal is signed by the leaf it replaces; the new chain shows from the next message on.
        let renewal = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        alice.merge_commit(&gid).unwrap();
        let decoded = bob.process(&gid, &renewal).unwrap();
        assert_eq!(
            sender(&decoded),
            x509_sender(0, &alice_pub, b"cert-alice-1")
        );
        let ct = alice.encrypt(&gid, b"renewed").unwrap();
        let decoded = bob.process(&gid, &ct).unwrap();
        assert_eq!(
            sender(&decoded),
            x509_sender(0, &alice_pub, b"cert-alice-2")
        );
    }

    #[test]
    fn my_own_commit_read_back_names_my_own_leaf() {
        let (mut alice, alice_pub, _bob, _bob_pub, gid) = certificated_pair();
        let renewal = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        let decoded = alice.process(&gid, &renewal).unwrap();
        assert_eq!(
            sender(&decoded),
            x509_sender(0, &alice_pub, b"cert-alice-1")
        );
    }

    #[test]
    fn a_commit_that_removes_the_receiver_names_its_committer_and_ends_the_record() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        // Bob has an epoch noted before he is removed.
        let renewal = alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process_message(&gid, &renewal).unwrap();
        assert!(past_keys(&bob, &gid).is_some());

        let bob_index = leaf_index(&alice, &gid, &bob_pub);
        let removal = alice.remove_members(&gid, vec![bob_index]).unwrap();
        alice.merge_commit(&gid).unwrap();
        let decoded = bob.process_message(&gid, &removal).unwrap();

        assert_eq!(
            sender(&decoded),
            x509_sender(0, &alice_pub, b"cert-alice-2")
        );
        assert!(!bob.has_group(&gid));
        assert!(past_keys(&bob, &gid).is_none());
    }

    #[test]
    fn a_welcome_is_queued_even_when_the_past_keys_cannot_be_noted() {
        let (mut alice, _alice_pub, mut bob, gid, _commit) = alice_adding_bob();
        alice
            .provider
            .put_record(PAST_KEYS_PREFIX, &gid, &"not a list of epochs")
            .unwrap();
        let mut group = alice.load_group(&gid).unwrap();

        assert!(alice.merge_own(&mut group).is_err());

        assert_eq!(pending(&alice, &gid), None);
        join_queued(&mut bob, &welcomes(&alice, &gid)[0]);
        says(&mut alice, &mut bob, &gid, "joined all the same");
    }

    #[test]
    fn a_late_message_keeps_its_author_after_the_leaf_changes_hands() {
        let (mut alice, alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let late = bob.encrypt(&gid, b"sent before the removal").unwrap();

        let bob_index = leaf_index(&alice, &gid, &bob_pub);
        alice.remove_members(&gid, vec![bob_index]).unwrap();
        alice.merge_commit(&gid).unwrap();
        let (mut carol, carol_kp) = bob_key_package("carol", Some(b"cert-carol-1"));
        let add = alice.add_member(&gid, &carol_kp, None).unwrap();
        alice.merge_commit(&gid).unwrap();
        carol
            .join(&add.welcome, &alice.export_tree(&gid).unwrap())
            .unwrap();
        // Carol sits where Bob sat.
        assert_eq!(members(&alice, &gid)[1]["cert"], b64(b"cert-carol-1"));

        // The keys of past epochs are part of the exported state.
        let mut alice = restarted(&alice, "alice", &alice_pub);
        let decoded = alice.process_message(&gid, &late).unwrap();
        assert_eq!(
            sender(&decoded),
            x509_sender(bob_index, &bob_pub, b"cert-bob-1")
        );
    }

    #[test]
    fn a_merge_with_nothing_staged_keeps_the_past_epochs() {
        let (mut alice, _alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let late = bob.encrypt(&gid, b"from epoch 1").unwrap();
        alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        alice.merge_commit(&gid).unwrap();
        for _ in 0..PAST_EPOCHS {
            alice.merge_commit(&gid).unwrap();
        }
        let decoded = alice.process_message(&gid, &late).unwrap();
        assert_eq!(sender(&decoded), x509_sender(1, &bob_pub, b"cert-bob-1"));
    }

    #[test]
    fn a_message_whose_sender_key_is_not_known_is_refused() {
        let (mut alice, _alice_pub, mut bob, _bob_pub, gid) = certificated_pair();
        let late = bob.encrypt(&gid, b"from epoch 1").unwrap();
        alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        alice.merge_commit(&gid).unwrap();
        alice.provider.delete_record(PAST_KEYS_PREFIX, &gid);
        assert_eq!(
            alice.process_message(&gid, &late).err().unwrap(),
            "the sender's signature key is unknown"
        );
    }

    #[test]
    fn an_external_commit_is_refused() {
        let (mut alice, gid) = alice_with_group(None);
        let group = alice.load_group(&gid).unwrap();
        let info = group
            .export_group_info(
                alice.provider.crypto(),
                alice.signer.as_ref().unwrap(),
                true,
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        let info = match MlsMessageIn::tls_deserialize_exact(&info)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::GroupInfo(info) => info,
            _ => panic!("not a group info"),
        };

        let (mallory, _kp) = bob_key_package("mallory", None);
        let signer = mallory.signer.as_ref().unwrap();
        let (_group, bundle) = MlsGroup::external_commit_builder()
            .build_group(&mallory.provider, info, mallory.cwk.clone().unwrap())
            .unwrap()
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(caps())
                    .build(),
            )
            .load_psks(mallory.provider.storage())
            .unwrap()
            .build(
                mallory.provider.rand(),
                mallory.provider.crypto(),
                signer,
                |_| true,
            )
            .unwrap()
            .finalize(&mallory.provider)
            .unwrap();
        let commit = bundle.into_commit().tls_serialize_detached().unwrap();

        assert_eq!(
            alice.process_message(&gid, &commit).err().unwrap(),
            "unexpected MLS message from outside the group"
        );
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0.0);
        assert_eq!(members(&alice, &gid).len(), 1);
    }

    #[test]
    fn a_bare_proposal_is_refused_from_outside_and_from_a_member() {
        let (mut alice, _alice_pub, bob, _bob_pub, gid) = certificated_pair();

        let (mallory, mallory_kp) = bob_key_package("mallory", Some(b"cert-mallory-1"));
        let kp = mallory.valid_key_package(&mallory_kp).unwrap();
        let outside = JoinProposal::new::<MemoryStorage>(
            kp,
            GroupId::from_slice(&gid),
            GroupEpoch::from(1),
            mallory.signer.as_ref().unwrap(),
        )
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
        assert_eq!(
            alice.process_message(&gid, &outside).err().unwrap(),
            "unexpected MLS message from outside the group"
        );

        let mut group = bob.load_group(&gid).unwrap();
        let (proposal, _reference) = group
            .propose_self_update(
                &bob.provider,
                bob.signer.as_ref().unwrap(),
                LeafNodeParameters::default(),
            )
            .unwrap();
        let proposal = proposal.tls_serialize_detached().unwrap();
        let refusal = alice.process_message(&gid, &proposal).err().unwrap();
        assert!(refusal.starts_with("unexpected MLS message (protocol carries"));
        assert_eq!(alice.group_epoch(&gid).unwrap(), 1.0);
    }

    /// Everything the client has stored, to show what an erased group leaves behind.
    fn stored(client: &MlsClient) -> std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
        let map = client.provider.storage.values.read().unwrap();
        map.clone().into_iter().collect()
    }

    fn keys_of(map: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<String> {
        map.keys()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect()
    }

    #[test]
    fn a_deleted_group_leaves_nothing_and_the_others_work_on() {
        let mut alice = MlsClient::new(None).unwrap();
        let alice_pub = alice.create_identity("alice").unwrap();
        let other = alice
            .create_group(Some(b"other-org".as_slice().into()))
            .unwrap();
        let (mut carol, carol_kp) = bob_key_package("carol", None);
        let add = alice.add_member(&other, &carol_kp, None).unwrap();
        alice.merge_commit(&other).unwrap();
        carol
            .join(&add.welcome, &alice.export_tree(&other).unwrap())
            .unwrap();
        let before = stored(&alice);

        // A group with everything a group can have stored: a queued Welcome, past epochs and a staged Commit.
        let gid = alice
            .create_group(Some(b"wiped-org".as_slice().into()))
            .unwrap();
        let (_bob, bob_kp) = bob_key_package("bob", None);
        alice
            .add_member(&gid, &bob_kp, Some("bob-id".into()))
            .unwrap();
        alice.merge_commit(&gid).unwrap();
        alice.update_certificate(&gid, b"cert-alice-1").unwrap();
        alice.merge_commit(&gid).unwrap();
        alice.update_certificate(&gid, b"cert-alice-2").unwrap();
        assert!(pending(&alice, &gid).is_some());
        assert!(past_keys(&alice, &gid).is_some());
        assert_eq!(welcomes(&alice, &gid).len(), 1);

        alice.delete_group(&gid).unwrap();

        let after = stored(&alice);
        assert_eq!(keys_of(&after), keys_of(&before));
        assert!(after == before, "another group's state was changed");
        assert!(!alice.has_group(&gid));

        // The state exported now holds the other group and the identity, and both still work.
        let mut alice = restarted(&alice, "alice", &alice_pub);
        assert!(!alice.has_group(&gid));
        assert!(alice.has_group(&other));
        says(&mut alice, &mut carol, &other, "still here");
        says(&mut carol, &mut alice, &other, "and here");
        alice.create_key_package().unwrap();
    }

    #[test]
    fn a_joiner_deletes_a_group_completely_and_can_be_added_again() {
        let mut bob = MlsClient::new(None).unwrap();
        bob.create_identity("bob").unwrap();
        bob.set_certificate(b"cert-bob-1").unwrap();
        let identity_only = stored(&bob);
        let (mut alice, gid) = alice_with_group(None);
        let join = |alice: &mut MlsClient, bob: &mut MlsClient| {
            let kp = bob.create_key_package().unwrap();
            let add = alice.add_member(&gid, &kp, None).unwrap();
            alice.merge_commit(&gid).unwrap();
            bob.join_group(&add.welcome, &alice.export_tree(&gid).unwrap())
                .unwrap();
        };
        join(&mut alice, &mut bob);
        let renewal = alice.update_certificate(&gid, b"cert-alice-1").unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process_message(&gid, &renewal).unwrap();

        bob.delete_group(&gid).unwrap();
        assert_eq!(keys_of(&stored(&bob)), keys_of(&identity_only));

        // A device taken off the group and added back starts afresh.
        let members_before = members(&alice, &gid);
        let stale = members_before[1]["index"].as_u64().unwrap() as u32;
        alice.remove_members(&gid, vec![stale]).unwrap();
        alice.merge_commit(&gid).unwrap();
        join(&mut alice, &mut bob);
        says(&mut alice, &mut bob, &gid, "welcome back");
    }

    #[test]
    fn a_group_the_device_was_removed_from_can_be_deleted() {
        let (mut alice, _alice_pub, mut bob, bob_pub, gid) = certificated_pair();
        let bob_index = leaf_index(&alice, &gid, &bob_pub);
        let removal = alice.remove_members(&gid, vec![bob_index]).unwrap();
        alice.merge_commit(&gid).unwrap();
        bob.process_message(&gid, &removal).unwrap();

        bob.delete_group(&gid).unwrap();

        let kept = MlsGroup::load(bob.provider.storage(), &GroupId::from_slice(&gid)).unwrap();
        assert!(kept.is_none());
    }

    #[test]
    fn deleting_a_group_that_is_not_here_changes_nothing() {
        let (mut alice, gid) = alice_with_group(None);
        let before = stored(&alice);
        alice.delete_group(b"never-joined").unwrap();
        assert!(stored(&alice) == before);
        alice.delete_group(&gid).unwrap();
        alice.delete_group(&gid).unwrap();
        assert!(!alice.has_group(&gid));
    }
}
