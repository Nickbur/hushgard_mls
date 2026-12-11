# Contributing

This repository is open source under the [GNU AGPL-3.0](LICENSE).

## Before you start

- Security issues never go into a public issue. Follow [SECURITY.md](SECURITY.md) instead.
- Bugs and questions: open a GitHub issue.
- A pull request is merged only after you sign the [Contributor License Agreement](CLA.md). The
    CLA Assistant bot asks you to sign it on your first pull request. The Hushgard apps and server
    software are closed source, and the CLA lets an accepted change go into them as well.

## What a good pull request looks like

- One focused change, explained in the description.
- Only vetted libraries and published standards are used (here: OpenMLS, RFC 9420). A change that
    brings in home-made cryptography (a custom primitive or protocol) won't be merged.
- Tests travel with the code: new behaviour comes with tests, changed behaviour updates them. The
    coverage gate is 80% for lines, functions and regions.
- `npm run build` passes locally: formatting, the text and style check, `cargo fmt`, clippy with
    `-D warnings`, the tests of the build scripts, the coverage gate, the wasm tests and the wasm
    build. `npm run fix` applies Prettier, `cargo fmt` and `clippy --fix`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
    (`type(scope): subject`), and a hook checks them.

I review every change to cryptographic code with extra care, so a review can take a while.
