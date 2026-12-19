EVM-compatible M-of-N MPC wallet creation and signing using Rust and CGGMP24.

The coordinator manages sessions and relays messages. Independent clients perform cryptographic operations. Private keys, secret shares, and private auxiliary material must never leave clients. Confidential peer messages must be end-to-end encrypted. Never reconstruct the private key.

# Engineering principles
- Ask rather than assume when decisions have significant consequences.
- We don't care about breaking changes.
- Prefer deep modules with small interfaces over numerous shallow modules.
- Organize code top-down: module responsibility, public operations, private helpers.
- Document all types, fields, variants, and functions concisely.
- Prefer descriptive names, named structs, and straightforward destructuring.
- Separate domain logic from transport, serialization, and persistence.
- Make invalid states unrepresentable. Prefer enums over combinations of booleans and options.
- Validate at boundaries; trust validated domain values internally.
- Avoid forwarding-only wrappers, premature abstractions, and backward-compatibility layers.
- Organize tests as readable business scenarios.
- Run formatting, Clippy after changes.
- Never compromise security for implementation simplicity.
- Always use `<name>/mod.rs` for Rust modules with file-based submodules. When adding the first such submodule, move `<name>.rs` to `<name>/mod.rs`. Keep leaf modules in `<name>.rs` and crate roots in `lib.rs` or `main.rs`.
- Organize modules around distinct responsibilities. Prefer one primary struct per module, keeping closely related supporting types and private helpers alongside it. Extract submodules when they encapsulate independent behavior and invariants behind a small interface.
