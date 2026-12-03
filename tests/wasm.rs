//! JsError paths: `JsError` panics off-wasm, so these run under `wasm-pack test --node`.
#![cfg(target_arch = "wasm32")]

use hushgard_mls::*;
use wasm_bindgen_test::*;

const GARBAGE: [u8; 5] = [0xde, 0xad, 0xbe, 0xef, 0x01];

fn client_with_identity() -> MlsClient {
    let mut c = MlsClient::new(None).ok().expect("new client");
    c.create_identity("alice").ok().expect("identity");
    c
}

#[wasm_bindgen_test]
fn happy_path_group_epoch_is_zero() {
    let mut c = client_with_identity();
    let gid = c.create_group(None).ok().expect("group");
    assert_eq!(c.group_epoch(&gid).ok().expect("epoch"), 0.0);
}

#[wasm_bindgen_test]
fn new_rejects_corrupt_state() {
    assert!(MlsClient::new(Some(GARBAGE.to_vec().into_boxed_slice())).is_err());
}

#[wasm_bindgen_test]
fn key_package_without_identity_errors() {
    let mut c = MlsClient::new(None).ok().expect("new client");
    assert!(c.create_key_package().is_err());
}

#[wasm_bindgen_test]
fn create_group_without_identity_errors() {
    let mut c = MlsClient::new(None).ok().expect("new client");
    assert!(c.create_group(None).is_err());
}

#[wasm_bindgen_test]
fn load_identity_unknown_signer_errors() {
    let mut c = MlsClient::new(None).ok().expect("new client");
    assert!(c.load_identity("alice", &GARBAGE).is_err());
}

#[wasm_bindgen_test]
fn unknown_group_errors() {
    let mut c = client_with_identity();
    assert!(c.group_epoch(b"nope").is_err());
    assert!(c.encrypt(b"nope", b"hi").is_err());
    assert!(c.export_call_secret(b"nope", b"ctx").is_err());
}

#[wasm_bindgen_test]
fn join_non_welcome_errors() {
    let mut c = client_with_identity();
    assert!(c.join(&GARBAGE, &GARBAGE).is_err());
}

#[wasm_bindgen_test]
fn process_garbage_errors() {
    let mut c = client_with_identity();
    let gid = c.create_group(None).ok().expect("group");
    assert!(c.process(&gid, &GARBAGE).is_err());
}

#[wasm_bindgen_test]
fn add_member_garbage_key_package_errors() {
    let mut c = client_with_identity();
    let gid = c.create_group(None).ok().expect("group");
    assert!(c.add_member(&gid, &GARBAGE).is_err());
}

#[wasm_bindgen_test]
fn join_valid_non_welcome_message_errors() {
    let mut alice = client_with_identity();
    let mut bob = MlsClient::new(None).ok().expect("new client");
    bob.create_identity("bob").ok().expect("identity");
    let kp = bob.create_key_package().ok().expect("key package");
    let gid = alice.create_group(None).ok().expect("group");
    let added = alice.add_member(&gid, &kp).ok().expect("add");
    let tree = alice.export_tree(&gid).ok().expect("tree");
    // A well-formed MlsMessage holding a Commit, not a Welcome -> "not a welcome".
    assert!(bob.join(&added.commit(), &tree).is_err());
}
