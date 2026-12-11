# Hushgard High-Security Engine

The extra-strong lock behind Hushgard's most sensitive conversations.

Hushgard is private chat and calls for organizations. For the conversations that matter most, it
offers a high-security kind of chat with an even stronger lock: the keys keep changing as people
talk, so a key stolen today cannot open yesterday's messages, and after a scare the conversation
can lock the intruder out and become safe again.

Every device in such a chat has its own key and must be vouched for by the organization, so nobody
can quietly slip a stranger into the room. The lock follows a published, openly reviewed standard
for private group messaging rather than a home-made recipe.

This repository holds that engine, published openly so anyone can check how it works. People never
use it directly: it works quietly inside the Hushgard app whenever someone opens a high-security
chat. The rest of Hushgard's cryptography lives next door, in
[hushgard_crypto](https://github.com/Nickbur/hushgard_crypto).

## What's inside

OpenMLS (RFC 9420) compiled to WebAssembly for Hushgard's high-security chat type. Ciphersuite:
FIPS P-256 (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`). The crate drives a vetted MLS
implementation; MLS itself is never written by hand here.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked      # once
wasm-pack build --target web --release --scope nickbur
```

Output lands in `pkg/`: the npm package `@nickbur/hushgard-mls` (`hushgard_mls_bg.wasm`, the JS
glue and `.d.ts`). `wasm-opt` is disabled (binaryen is fetched from GitHub at build time); re-enable it in
CI where binaryen is available for a smaller binary.

Native crypto logic is validated with `cargo test`.

Until the package is published to npm, `@nickbur/hushgard-crypto` and the Hushgard app consume
`pkg/` through a local `file:` dependency, so build this crate (above) first.

## License, contributions, security

- License: [GNU AGPL-3.0-only](LICENSE).
- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md) under the [Contributor License Agreement](CLA.md).
- Vulnerabilities: report them privately as described in [SECURITY.md](SECURITY.md).
