# AGENTS.md

## Document Roles

- `README.md`: user-oriented overview, setup, constraints, and normal usage for entry-level engineers who can use a basic Unix-like environment.
- `RULES.md`: concise invariants and development rules that code changes should preserve.
- `AGENTS.md`: maintenance-oriented workflow for intermediate programmers who already know the Nix and Rust ecosystems, and for AI coding agents.

## Writing Conventions

- Write guides, maintenance notes, code comments, commit messages, and other repository text in English.
- Keep user-facing guidance consistent across `README.md`, `AGENTS.md`, Rust doc comments, CLI help text, and examples.
- If any spec-level comment, implementation detail, or guide document (`*.md`) changes, review the matching code, comments, examples, commands, and constraints so they do not drift apart.
- In particular, if you change CLI options, defaults, limitations, build or test steps, or the Nix entry points and outputs, update the Rust comments, user guide, and maintenance guide in the same pass.

## Repository Layout

- `flake.nix`: the only Nix entry point; defines the package, runnable app, and dev shell.
- `Cargo.toml` and `Cargo.lock`: Rust package manifest and dependency lockfile for the whole project.
- `README.md`: user-oriented setup and usage guide.
- `AGENTS.md`: maintenance-oriented guide for contributors and coding agents.
- `RULES.md`: concise development rules and invariants to preserve during code changes.
- `src/`: Rust implementation modules for the `jsh` binary.

## Key Code Paths

- `src/main.rs`: the program entry point. It parses the CLI, initializes logging, and dispatches to either `server::run` or `client::run`.
- `src/server.rs`: the `listen` side of the reverse tunnel. It authenticates the control session, binds the gate listener, and multiplexes forwarded streams over the encrypted control channel.
- `src/client.rs`: the `reverse-tunnel` side. It connects to the remote server, completes the client handshake, and bridges each opened remote stream to the local TCP service.
- `src/cli.rs`: CLI schema, validation, help text, and key-preparation guidance.
- `src/protocol.rs`, `src/framing.rs`, and `src/crypto.rs`: wire format, transport framing, and cryptographic derivation.

## Maintenance Rules

- Before changing code, read `RULES.md` and keep the change aligned with it unless you are intentionally updating the project rules.
- As long as the Rust build is fully described by the root `Cargo.toml` and `Cargo.lock`, do not add extra Nix package files.
- If you add development tools, change only `devShells.default.packages`.
- Keep normal usage examples in `README.md`. Keep this file focused on repository workflow, maintenance notes, and command checks.

## Development Commands

Enter the development shell:

```bash
nix develop
```

Build the package:

```bash
nix build
```

`nix build` uses `flake.nix` and skips `client::tests::reverse_tunnel_echoes_multiple_connections` because the Nix sandbox blocks that loopback socket integration test.

Run the package:

```bash
nix run
```

Compile inside the dev shell:

```bash
nix develop --command cargo build
```

Format:

```bash
nix develop --command cargo fmt
```

Test:

```bash
nix develop --command cargo test
```

Lint:

```bash
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
```
