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

- Runs MLS through OpenMLS 0.6 with the `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` ciphersuite (P-256).
- Gives every device its own leaf in the group. Removing a person removes all of their devices in one Commit, and the keys rotate, so they can't read anything sent after that.
- Swaps a device's starting Basic credential for its X.509 certificate chain. Once a device holds a certificate, it refuses to add a member who doesn't.
- Adds and removes members in two steps. The Commit goes to the delivery service first and is merged only after the service accepts it, so a client's state never runs ahead of the group when another member's Commit wins the epoch.
- Derives the media key for a call from the current epoch: an MLS exporter secret bound to the call id. Every Commit changes it, so a removed member can't derive the key of a later epoch.
- Exports its whole state (keys and groups) as one blob for the app to keep encrypted at rest, and refuses a corrupt blob instead of starting half empty.
- Rejects bare Proposals and any other message outside the protocol instead of dropping them silently.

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
const text = new TextDecoder().decode(decoded.content);

// Keep the state encrypted at rest and restore it later with new MlsClient(state).
const state = alice.export_state();
```

In Node.js, hand `init` the wasm bytes: `await init({ module_or_path: readFileSync('pkg/hushgard_mls_bg.wasm') })`.

## API

`MlsClient` takes and returns bytes as `Uint8Array`.

- Identity: `create_identity(name)` returns the public signature key, `load_identity(name, sigPub)` restores it, `set_certificate(chain)` switches to the X.509 credential, `create_key_package()` makes a KeyPackage to publish.
- Groups: `create_group(groupId?)`, `has_group`, `group_epoch`, `group_members` (JSON with each leaf index and certificate), `member_certificates`.
- Membership: `add_member(groupId, keyPackage)` returns `{ commit, welcome }`, `remove_members(groupId, leafIndices)` returns a Commit, then `merge_commit` once the delivery service accepts it or `clear_commit` if it rejects it. `export_tree` and `join(welcome, ratchetTree)` bring a new member in.
- Messages: `encrypt(groupId, plaintext)` and `process(groupId, message)`, which returns `{ kind, content }` with `kind` either `application` or `commit`.
- Calls: `export_call_secret(groupId, callId)` returns 32 bytes.
- State: `export_state()` and `new MlsClient(state)`.

`p256_ciphersuite()` returns the ciphersuite id.

## Install

The package isn't on npm yet. Until it is, build it from source with [Rust](https://rustup.rs) and wasm-pack:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked
git clone https://github.com/Nickbur/hushgard_mls.git
cd hushgard_mls
wasm-pack build --target web --release --scope nickbur
```

`pkg/` then holds the package `@nickbur/hushgard-mls`: `hushgard_mls_bg.wasm`, the JavaScript glue and the TypeScript types. A project in the same folder can depend on it with `"@nickbur/hushgard-mls": "file:../hushgard_mls/pkg"`. `wasm-opt` is off because wasm-pack would download binaryen during the build; turn it on in `Cargo.toml` where binaryen is installed to get a smaller binary.

## Development

`cargo test` runs the native tests, and `wasm-pack test --node` runs the error paths that exist only in WebAssembly. `npm install` (Node.js 24.16 or newer) brings in Prettier and Vitest, and then `npm run build` is the gate: Prettier, a check on text and styles, `cargo fmt`, Clippy with warnings as errors, the tests of the build scripts, coverage of at least 80% for lines, functions and regions through `cargo llvm-cov`, the wasm tests and the wasm build. The coverage step needs `cargo install cargo-llvm-cov` and `rustup component add llvm-tools-preview`. `npm run fix` applies Prettier, `cargo fmt` and `clippy --fix`.

Bug reports go to [GitHub issues](https://github.com/Nickbur/hushgard_mls/issues). A pull request is merged after you sign the [Contributor License Agreement](CLA.md), and [CONTRIBUTING.md](CONTRIBUTING.md) lists what a change has to meet. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

[GNU Affero General Public License v3.0](LICENSE). You can run, study, change and share the code. If you run a modified version for others over a network, the AGPL requires you to offer them its source.

The Hushgard apps, server software and services are separate products and aren't part of this repository. I build them: [hushgard.com](https://hushgard.com), [burakov.net](https://burakov.net).

<p align="center">
    <sub>Made by <a href="https://burakov.net">burakov</a> / <a href="https://hushgard.com">Hushgard</a> / <a href="https://github.com/Nickbur/hushgard_crypto">Hushgard Crypto</a> / <a href="https://github.com/Nickbur/hushgard_mls/issues">Issues</a></sub>
</p>
