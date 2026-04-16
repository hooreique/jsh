# jsh

`jsh` is named after the Japanese word `joushou` ("rising").

It is a small Rust CLI for one narrow job: a reverse tunnel that speaks only the protocol defined in this repository. It is not OpenSSH-compatible.

Most users do not need this program.

If you can use `ssh`, use `ssh`.

If `ssh` is unavailable for reasons that are, naturally, impossible to discuss in detail, `jsh` may still be useful.

## Why

`jsh` exists for the awkward environment where you need a reverse tunnel, but OpenSSH is not an option.

It does four things:

- Opens a gate port on the server
- Connects that gate port to a local TCP service on the client
- Encrypts traffic end to end between the server and client
- Multiplexes multiple TCP connections over one control session

## Constraints

- The only supported key format is `P-256 EC PEM`.
- The server stores the public key. The client stores the private key.
- The server gate port binds only to the explicit `--gate-ipv4` address.
- `--gate-ipv4 0.0.0.0` exposes the gate port on all IPv4 interfaces.
- One `reverse-tunnel` session connects one `gate-port` to one `local-port`.
- The server supports one authorized client key and one control session at a time.
- Port forwarding always targets `127.0.0.1:local-port` on the client.

## Build

```bash
nix build
```

The built binary is available at `./result/bin/jsh`.

For development commands and maintenance notes, see `AGENTS.md`.

## Key Setup

Generate the key pair with:

```bash
mkdir -p ~/.config/jsh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out       ~/.config/jsh/private-key.pem \
  -outpubkey ~/.config/jsh/authorized-key.pem
```

- `~/.config/jsh/private-key.pem`: keep this on the client machine
- `~/.config/jsh/authorized-key.pem`: copy this to the server machine

## Usage

Start the server:

```bash
jsh listen \
  --port 23670 \
  --gate-ipv4 127.0.0.1 \
  --auth ~/.config/jsh/authorized-key.pem
```

- `--port`: control port that accepts the reverse-tunnel session
- `--gate-ipv4`: IPv4 address to bind the server-side gate listener; use `0.0.0.0` for all IPv4 interfaces
- `--auth`: authorized client public key in PEM format
- `--log-level`: one of `ERROR`, `WARN`, `INFO`, `DEBUG`; default is `INFO`

Start the reverse tunnel from the client:

```bash
jsh reverse-tunnel \
  --host-fqdn jsh.example.com \
  --host-port 23670 \
  --id ~/.config/jsh/private-key.pem \
  --gate-port 18080 \
  --local-port 8080
```

Connection:
- `--host-fqdn` or `--host-ipv4`: remote `listen` server address
- `--host-port`: remote `listen` server control port

Authentication:
- `--id`: client private key in PEM format

Tunnel:
- `--gate-port`: port to open on the server
- `--local-port`: local TCP port to connect on the client machine

Other:
- `--log-level`: one of `ERROR`, `WARN`, `INFO`, `DEBUG`; default is `INFO`

If you need a literal IPv4 address:

```bash
jsh reverse-tunnel \
  --host-ipv4 192.168.0.24 \
  --host-port 23670 \
  --id ~/.config/jsh/private-key.pem \
  --gate-port 18080 \
  --local-port 8080
```

`--host-fqdn` and `--host-ipv4` are mutually exclusive.

## Quick Check

On the client machine:

```bash
nc -l 8080
```

On the server machine:

```bash
echo hello | nc 127.0.0.1 18080
```

The string `hello` should arrive at the client's `nc` process. This quick check assumes the
server was started with `--gate-ipv4 127.0.0.1`. If the server was started with another
gate IPv4 address, connect to that address instead.

## Input Validation

`jsh` rejects invalid input during CLI parsing.

- `--host-fqdn` accepts only fully qualified domain names such as `jsh.example.com`.
- `--host-ipv4` accepts only IPv4 addresses.
- `--gate-ipv4` accepts only literal IPv4 addresses that can be bound on the server; `0.0.0.0` means all IPv4 interfaces.
- `--port`, `--host-port`, `--gate-port`, and `--local-port` accept only `1..=65535`.
- `--auth` and `--id` must point to existing, readable key files.
- Missing or invalid key arguments include key-generation guidance in the error message.

## Encryption

`jsh` uses P-256 ECDH and AES-256-GCM.

- The main control session gets its own ephemeral key exchange and session key.
- Each forwarded TCP stream gets its own fresh key as well.
- IVs are derived from a nonce prefix plus a monotonic counter, so they are not reused under the same key.
