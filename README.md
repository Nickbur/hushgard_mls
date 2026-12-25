<p align="center">
    <img src="docs/icon.png" width="96" height="96" alt="Hushgard">
</p>

<h1 align="center">Hushgard High-Security Engine</h1>

<p align="center">
    <strong>The engine behind Hushgard's high-security chats.</strong><br>
    OpenMLS (RFC 9420) compiled to WebAssembly, with a small JavaScript API.
</p>

<p align="center">
    <a href="https://hushgard.com"><strong>Hushgard</strong></a>
    &nbsp;/&nbsp;
    <a href="https://github.com/Nickbur/hushgard_crypto">Hushgard Crypto</a>
    &nbsp;/&nbsp;
    <a href="SECURITY.md">Report a vulnerability</a>
</p>

Hushgard is private chat and calls for organizations. For the conversations that matter most, it offers a high-security kind of chat: the keys keep changing as people talk, so a key stolen today can't open yesterday's messages, and after a scare the conversation can lock the intruder out and become safe again.

Every device in such a chat has its own key and must be vouched for by the organization, so a stranger can't be added to the room without a certificate from the organization. People never use this engine directly: it works inside the Hushgard app whenever someone opens a high-security chat. The rest of Hushgard's cryptography lives in [hushgard_crypto](https://github.com/Nickbur/hushgard_crypto), which loads this engine through its `/mls` entry.

## What it does

- Runs MLS through OpenMLS 0.10 (release candidate 4, pinned) with the `MLS_128_MLKEM768P256_AES128GCM_SHA256_P256` ciphersuite: the key exchange combines ML-KEM-768 with P-256, so traffic recorded today stays closed to a future quantum computer, and signatures stay ECDSA P-256. The cryptography comes from libcrux, whose ML-KEM is formally verified.
- Gives every device its own leaf in the group. Removing a person removes all of their devices in one Commit, and the keys rotate, so they can't read anything sent after that.
- Swaps a device's starting Basic credential for its X.509 certificate chain. Once a device holds a certificate, it refuses to add a member who doesn't.
- Renews the certificate in a group the device already belongs to: a self-update Commit carries the new chain under the same signature key, so short-lived certificates work in long-lived chats.
- Checks a published KeyPackage before anyone is added: both signatures, the lifetime and the ciphersuite.
- Reports the signature key of every leaf next to its certificate chain. MLS treats the chain as opaque bytes, so the application has to verify it against its CA and require the certificate's public key to equal that signature key. Without the second check, a member could carry someone else's certificate.
- Says who wrote every message and who made every Commit: the leaf MLS verified the signature against, with its signature key and credential, as it was in the epoch of the message. The application has to compare it with the author its delivery service claims and drop a message where they differ, or the service could put one member's words under another's name. A Commit is already merged by then, so a committer who fails the check can only be warned about and removed. [SECURITY.md](SECURITY.md) lists the checks.
- Adds and removes members in two steps. The Commit goes to the delivery service first and is merged only after the service accepts it, so a client's state never runs ahead of the group when another member's Commit wins the epoch.
- Finishes a Commit after a restart. A staged Commit is part of the exported state: `process` merges it when the delivery service's log hands the same bytes back, and drops it when another member's Commit took the epoch. The Welcome of an add waits there until it is delivered.
- Lets a removed device come back: a Welcome that adds it again replaces the copy of the group it kept, while a device that is still a member keeps refusing a second Welcome. `has_group` is false for a group the device was removed from.
- Keeps the message keys of the last three epochs, so a message sent just before a Commit still opens after it; anything older is gone.
- Derives the media key for a call from the current epoch: an MLS exporter secret bound to the call id. Every Commit changes it, so a removed member can't derive the key of a later epoch.
- Exports its whole state (keys and groups) as one blob for the app to keep encrypted at rest, and refuses a corrupt blob instead of starting half empty.
- Rejects bare Proposals, external Commits and any other message outside the protocol instead of dropping them silently.

## Example

Two clients, as they would run in two browsers:

```js
import init, { MlsClient } from '@nickbur/hushgard-mls';

await init(); // in a browser, fetches hushgard_mls_bg.wasm next to the module

const encoder = new TextEncoder();
const alice = new MlsClient();
const bob = new MlsClient();
alice.create_identity('alice-laptop');
bob.create_identity('bob-phone');

// Bob publishes a KeyPackage; Alice creates the group and adds him.
const keyPackage = bob.create_key_package();
const groupId = alice.create_group(encoder.encode('chat-42'));
const { commit, welcome } = alice.add_member(groupId, keyPackage);

// Send `commit` to your delivery service. Once it accepts it:
alice.merge_commit(groupId);
const ratchetTree = alice.export_tree(groupId);

// Bob joins from the Welcome and the group's ratchet tree.
bob.join(welcome, ratchetTree);

const ciphertext = alice.encrypt(groupId, encoder.encode('The contract draft is in the shared folder'));
const decoded = bob.process(groupId, ciphertext); // decoded.kind === 'application'
// The author as MLS verified it. Drop the message if it isn't who your delivery service named.
const sender = JSON.parse(decoded.sender); // { index, sig_pub, cert, credential_type, identity }
const text = new TextDecoder().decode(decoded.content);

// Keep the state encrypted at rest and restore it later with new MlsClient(state).
const state = alice.export_state();
```

Certificates, where `chain` is the X.509 chain your CA issued for the key that `create_identity` returned:

```js
// Before adding a device: verify `cert` and require its public key to be `sig_pub`.
const { sig_pub, cert } = JSON.parse(alice.key_package_info(keyPackage));

// Before the certificate in a group expires, renew it in that group.
const renewal = alice.update_certificate(groupId, chain);
// Send `renewal` to your delivery service, then merge_commit (accepted) or clear_commit (rejected).
```

In Node.js, hand `init` the wasm bytes: `await init({ module_or_path: readFileSync('pkg/hushgard_mls_bg.wasm') })`.

## API

`MlsClient` takes and returns bytes as `Uint8Array`.

- Identity: `create_identity(name)` returns the public signature key (a 65-byte uncompressed P-256 point), `load_identity(name, sigPub)` restores it, `set_certificate(chain)` switches to the X.509 credential for new KeyPackages and groups, `create_key_package()` makes a KeyPackage to publish.
- Groups: `create_group(groupId?)`, `has_group`, `group_epoch`, `delete_group(groupId)` erases one group's secrets, keys and staged data and leaves the others and the identity alone (persist the state afterwards), `group_members` returns JSON `[{ "index", "sig_pub", "cert" }]`, `member_certificates` returns the chains alone. `sig_pub` and `cert` are base64, and `cert` is empty for a Basic credential.
- KeyPackages: `key_package_info(keyPackage)` validates one and returns JSON `{ "sig_pub", "cert" }`. It throws on a KeyPackage that is malformed, forged, expired or made for another ciphersuite.
- Membership: `add_member(groupId, keyPackage, invitee?)` returns `{ commit, welcome }`, `remove_members(groupId, leafIndices)` and `update_certificate(groupId, chain)` return a Commit. Each of the three is staged: call `merge_commit` once the delivery service accepts the Commit or `clear_commit` if it rejects it. `export_tree` and `join(welcome, ratchetTree)` bring a new member in.
- Recovery: save `export_state()` before sending a Commit. `pending_commit(groupId)` returns the staged bytes (`undefined` when there are none), to send again if the service holds nothing for that epoch. With `invitee`, `undelivered_welcomes(groupId)` returns JSON `[{ "userId", "welcome", "tree" }]` (base64) after the merge, and `drop_welcome(groupId, welcome)` removes a delivered one.
- Messages: `encrypt(groupId, plaintext)` and `process(groupId, message)`, which returns `{ kind, content, sender }` with `kind` either `application` or `commit`.
- Sender: `sender` is JSON `{ "index", "sig_pub", "cert", "credential_type", "identity" }` for the author of a message or the committer of a Commit. `credential_type` is `x509` (`cert` holds the base64 chain, `identity` is empty) or `basic` (`identity` holds the base64 name, `cert` is empty). It describes the leaf in the epoch of the message, so `index` may since belong to another device: judge the author by `sig_pub` and `cert`.
- Calls: `export_call_secret(groupId, callId)` returns 32 bytes.
- State: `export_state()` and `new MlsClient(state)`. A state saved by an earlier build has no signature keys for its past epochs, so messages of up to three epochs before the upgrade are refused, once.

`ciphersuite()` returns the ciphersuite id (`0x0012`).

## Install

```bash
npm install @nickbur/hushgard-mls
```

To build from source, you need [Rust](https://rustup.rs) and wasm-pack:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked
git clone https://github.com/Nickbur/hushgard_mls.git
cd hushgard_mls
wasm-pack build --target web --release --scope nickbur
```

`pkg/` then holds the package: `hushgard_mls_bg.wasm`, the JavaScript glue and the TypeScript types. `wasm-opt` is off because wasm-pack would download binaryen during the build; turn it on in `Cargo.toml` where binaryen is installed to get a smaller binary.

## Development

`cargo test` runs the native tests, and `wasm-pack test --node` runs the error paths that exist only in WebAssembly. `npm install` (Node.js 24.16 or newer) brings in Prettier and Vitest, and then `npm run build` is the gate: Prettier, a check on text and styles, `cargo fmt`, Clippy with warnings as errors, the tests of the build scripts, coverage of at least 80% for lines, functions and regions through `cargo llvm-cov`, the wasm tests and the wasm build. The coverage step needs `cargo install cargo-llvm-cov` and `rustup component add llvm-tools-preview`. `npm run fix` applies Prettier, `cargo fmt` and `clippy --fix`.

Bug reports go to [GitHub issues](https://github.com/Nickbur/hushgard_mls/issues). A pull request is merged after you sign the [Contributor License Agreement](CLA.md), and [CONTRIBUTING.md](CONTRIBUTING.md) lists what a change has to meet. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Releasing

I release by tagging a commit `vX.Y.Z`. The [release workflow](.github/workflows/release.yml) stops unless the tag matches the version in both `Cargo.toml` and `package.json`, then runs the whole `npm run build` (Clippy, tests, the coverage gate, the wasm tests and the wasm build) and publishes `pkg/` to npm. The package carries [provenance](https://docs.npmjs.com/generating-provenance-statements), which links it to the commit and the workflow run that built it: `npm audit signatures` checks it in your project.

## License

[GNU Affero General Public License v3.0](LICENSE). You can run, study, change and share the code. If you run a modified version for others over a network, the AGPL requires you to offer them its source.

The Hushgard apps, server software and services are separate products and aren't part of this repository. I build them: [hushgard.com](https://hushgard.com), [burakov.net](https://burakov.net).

<p align="center">
    <sub>Made by <a href="https://burakov.net">burakov</a> / <a href="https://hushgard.com">Hushgard</a> / <a href="https://github.com/Nickbur/hushgard_crypto">Hushgard Crypto</a> / <a href="https://github.com/Nickbur/hushgard_mls/issues">Issues</a></sub>
</p>
