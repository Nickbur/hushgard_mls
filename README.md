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
`npm run re-install-npm` in `bastion_app` runs all three steps for you (Rust must be installed).

Docs (authoritative — engine API, design rationale, status) →
`burakov_docs/bastion/bastion-built.md` ("high_security … MLS") + `bastion-todo.md` §B5.
This README is a pointer, not the content home.
