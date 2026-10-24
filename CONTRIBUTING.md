# Contributing

Thank you for helping make Hushgard's cryptography better. This repository is open source under
the [GNU AGPL-3.0](LICENSE).

## Before you start

- **Security issues are never reported here.** Follow [SECURITY.md](SECURITY.md) instead.
- Bugs and questions: open a GitHub issue.
- Pull requests are welcome, but every contributor must first sign the
  [Contributor License Agreement](CLA.md). The CLA Assistant bot asks you to sign it on your first
  pull request; nothing is merged before that.

## What a good pull request looks like

- One focused change, explained in the description.
- **No home-made cryptography.** Only vetted libraries and published standards are used (here:
  OpenMLS, RFC 9420); a change that introduces a custom primitive or protocol will not be merged.
- Tests travel with the code: new behaviour comes with tests, changed behaviour updates them.
  Coverage must stay at or above the gate (80% lines, functions and regions).
- `npm run build` passes locally (clippy with `-D warnings`, coverage gate, wasm tests, wasm build).
- Formatting comes from `npm run fix` (`cargo fmt` + `clippy --fix`).

Every change to cryptographic code is reviewed with extra care, so reviews can take a while.
