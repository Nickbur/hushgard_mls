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

# hushgard_mls

OpenMLS (RFC 9420) wrapped as WebAssembly for Hushgard's **high_security** chat type
(§B5 / H1–H9). Ciphersuite = **FIPS P-256** (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`, H3).
We drive a vetted MLS implementation — **never hand-roll MLS** (H2).

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked      # once
wasm-pack build --target web --release --scope nickbur
```

Output lands in `pkg/` — the npm package `@nickbur/hushgard-mls` (`hushgard_mls_bg.wasm` + JS glue
+ `.d.ts`). `wasm-opt` is disabled (binaryen is fetched from GitHub at build time); re-enable it in
CI where binaryen is available for a smaller binary.

Native crypto logic is validated with `cargo test`.

Until the package is published to npm, `@nickbur/hushgard-crypto` and the Hushgard app consume
`pkg/` through a local `file:` dependency, so build this crate (above) first.

## License, contributions, security

- License: [GNU AGPL-3.0-only](LICENSE).
- Contributions are welcome under the [Contributor License Agreement](CLA.md) — see
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Found a vulnerability? Report it privately as described in [SECURITY.md](SECURITY.md).
