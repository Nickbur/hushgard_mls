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

Native crypto logic is validated with `cargo test` (a 2-party group create → add via
Commit+Welcome → application-message roundtrip on P-256).

## Status

- ✅ OpenMLS→WASM build proven; P-256 group lifecycle validated (`cargo test`).
- ⏳ Next: full `#[wasm_bindgen]` handle API (create/add/remove/join/encrypt/decrypt/
  process + serialized state persistence), then X.509 credentials (H5) replacing
  BasicCredential.

Docs: `burakov_docs/bastion/bastion-todo.md` §B5.
