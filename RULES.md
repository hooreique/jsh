# RULES

Keep these rules unless there is a deliberate reason to change the project contract.

- Keep the program small and focused. `jsh` is only a reverse tunnel with `listen` and `reverse-tunnel`.
- Keep orchestration shallow in `main.rs`. Put command behavior in the dedicated modules.
- Prefer declarative CLI customization over custom parse flow. Keep `clap` help and error handling close to the default derive path unless a user-facing requirement cannot be met otherwise.
- Validate cheap failure cases before expensive work when the protocol allows it. Reject invalid input and unavailable local resources early.
- Keep the user-facing contract strict. If a value is intentionally unsupported, reject it with a clear error instead of silently accepting variants.
- Preserve the current network boundaries: the control listener binds to `0.0.0.0` on the selected `--port`, the server gate binds only to the explicit `--gate-ipv4` address, `--gate-ipv4 0.0.0.0` intentionally exposes the gate on all IPv4 interfaces, and client forwarding targets only `127.0.0.1:local-port`.
- Preserve the current scope limits: one authorized client key, one active control session at a time, and one gate-to-local mapping per `reverse-tunnel` session.
- Keep the wire format and cryptographic behavior explicit. If protocol, framing, nonce handling, or key derivation changes, update the spec comments and tests in the same pass.
- Prefer fixed-size data and simple data flow when sizes are known. Avoid unnecessary allocation and indirection in framing, protocol, and crypto paths.
- Keep packaging simple. Use the single root `flake.nix` unless the repository structure truly requires something else.
