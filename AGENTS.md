# AGENTS

Document audience:

- `README.md` is for entry-level engineers who can use a basic Unix-like environment.
- `AGENTS.md` is for intermediate programmers who already know the Nix and Rust ecosystems, and for AI coding agents.

Writing conventions:

- Write guides, maintenance notes, code comments, commit messages, and other repository text in English.
- Keep user-facing guidance consistent across `README.md`, `AGENTS.md`, Rust doc comments, CLI help text, and examples.

Document roles:

- `README.md` explains what `jsh` does, its user-facing constraints, setup, and normal usage.
- `RULES.md` records the project invariants and development rules that code changes should preserve.
- `AGENTS.md` explains how to work in this repository and how to keep code, docs, and packaging in sync.

Repository layout:

- `flake.nix`: the only Nix entry point; defines the package, runnable app, and dev shell.
- `Cargo.toml` and `Cargo.lock`: Rust package manifest and dependency lockfile for the whole project.
- `README.md`: user-oriented setup and usage guide.
- `AGENTS.md`: maintenance-oriented guide for contributors and coding agents.
- `RULES.md`: concise development rules and invariants to preserve during code changes.
- `src/`: all Rust implementation modules for the `jsh` binary.

Key code paths:

- `src/main.rs`: the program entry point. It parses the CLI, initializes logging, and dispatches to either `server::run` or `client::run`.
- `src/server.rs`: the `listen` side of the reverse tunnel. It authenticates the control session, binds the gate listener, and multiplexes forwarded streams over the encrypted control channel.
- `src/client.rs`: the `reverse-tunnel` side. It connects to the remote server, completes the client handshake, and bridges each opened remote stream to the local TCP service.

Maintenance rules:

- Before changing code, read `RULES.md` and keep the change aligned with it unless you are intentionally updating the project rules.
- As long as the Rust build is fully described by the root `Cargo.toml` and `Cargo.lock`, do not add extra Nix package files.
- If you add development tools, change only `devShells.default.packages`.
- If any spec-level comment, implementation detail, or guide document (`*.md`) changes, review the matching code, comments, examples, commands, and constraints so they do not drift apart.
- In particular, if you change CLI options, defaults, limitations, build or test steps, or the Nix entry points and outputs, update the Rust comments, user guide, and maintenance guide in the same pass.

Enter the development shell:

```bash
nix develop
```

Run the listen server locally:

```bash
jsh listen \
  --port 23670 \
  --gate-ipv4 127.0.0.1 \
  --auth ~/.config/jsh/authorized-key.pem
```

Build the package:

```bash
nix build
```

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
