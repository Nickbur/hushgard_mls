# Bastion High-Security Engine

The extra-strong lock behind Bastion's most sensitive conversations.

Bastion is private chat and calls for organizations. For the conversations that matter most, it
offers a high-security kind of chat with an even stronger lock: the keys keep changing as people
talk, so a key stolen today cannot open yesterday's messages, and after a scare the conversation
can lock the intruder out and become safe again.

Every device in such a chat has its own key and must be vouched for by the organization, so nobody
can quietly slip a stranger into the room. The lock follows a published, openly reviewed standard
for private group messaging rather than a home-made recipe.

This repository holds that engine. People never use it directly: it works quietly inside the
Bastion app whenever someone opens a high-security chat.

# bastion_mls

OpenMLS (RFC 9420) wrapped as WebAssembly for Bastion's **high_security** chat type
(§B5 / H1–H9). Ciphersuite = **FIPS P-256** (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`, H3).
We drive a vetted MLS implementation — **never hand-roll MLS** (H2).

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked      # once
wasm-pack build --target web --release
```

Output lands in `pkg/` (`bastion_mls_bg.wasm` + JS glue + `.d.ts`) — consumed by
`bastion_app`. `wasm-opt` is disabled (binaryen is fetched from GitHub at build time);
re-enable it in CI where binaryen is available for a smaller binary.

Native crypto logic is validated with `cargo test`.

Consumed by `bastion_app` via a `file:` dep — build this crate (above) before the app.
`npm run re-install-deps` in `bastion_app` runs all three steps for you (Rust must be installed).
