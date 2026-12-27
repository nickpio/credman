# credman

Agent-native credential vault with scoped sharing and private HTTPS use.

[![version](https://img.shields.io/badge/version-0.1.0-blue)](Cargo.toml)
[![license](https://img.shields.io/badge/license-MIT-green)](Cargo.toml)
[![platform](https://img.shields.io/badge/platform-Linux%20reference-lightgrey)](#platform-support)

> Agents receive scoped, expiring permission to **use** a credential.
> They never receive the credential.

## Demo

[![credman demo preview](docs/assets/credman-demo-preview.gif)](docs/assets/credman-demo.mp4)

Preview loops key moments — click through for the full 1080p narrated video, with audio (41s).

## Why this exists

Giving an AI agent a raw API key means the key lands in transcripts, tool
results, environment variables, and logs — and anyone (or any prompt) that can
read those surfaces can copy it.

Credman keeps secret values inside one trusted vault process. Agents exchange
opaque record references and bounded permissions. When an agent needs to call
a service, the vault — not the agent — injects the credential into a fixed,
supervisor-configured HTTPS request and returns only a delivery receipt.
There is no MCP tool that returns a secret, and no way for an agent to widen
its own access.

## Architecture

```mermaid
flowchart LR
    SUP["Trusted supervisor<br/>approves tasks · issues sessions<br/>holds the seed"]
    subgraph TRUSTED["Trusted side — secrets exist only here"]
        OWNER["Vault owner<br/>credman serve<br/>authorizes every request"]
        STORE[("Encrypted store<br/>mode 0700 dir · 0600 files")]
        CURL["Fixed HTTPS consumer<br/>curl · credentials via stdin"]
        ADMIN["Human admin channel<br/>connected Unix socket"]
    end
    subgraph UNTRUSTED["Agent side — no seed, no secret bytes"]
        BRIDGE["Bridge socket<br/>one-use token admission"]
        MCP1["credman mcp<br/>stdio frontend · Agent A"]
        MCP2["credman mcp<br/>stdio frontend · Agent B"]
        AGENTS["Agent harnesses / models<br/>references + receipts only"]
    end
    SUP -- "seed · config · admin FDs" --> OWNER
    SUP -- "supervisor FDs" --> ADMIN
    ADMIN --> OWNER
    OWNER --> STORE
    OWNER -- "credential → curl stdin only" --> CURL
    CURL --> ENDPOINT["Configured HTTPS endpoint"]
    BRIDGE --> OWNER
    MCP1 --> BRIDGE
    MCP2 --> BRIDGE
    AGENTS --> MCP1
    AGENTS --> MCP2
```

The rule of the whole design: **secret bytes cross only two edges** —
supervisor FDs into the owner at startup, and owner → curl stdin at delivery
time. Everything crossing to the MCP frontend and the agent is references,
metadata, and receipts.

One vault owner holds the encrypted store for its whole lifetime. The
supervisor approves tasks, assigns agent identities, configures destinations,
and issues private sessions. Each agent harness launches a `credman mcp`
frontend with its own session file; the frontend authenticates once and
forwards requests without ever opening the store or seeing the seed.

## How it works

### Bootstrap: secrets enter by file descriptor, never argv

The supervisor launches the owner and transfers three distinct inherited
descriptors (all above stdin/stdout/stderr, close-on-exec; unlisted
descriptors are closed):

- `--seed-fd` — the 24-word (256-bit, recommended) or 12-word (128-bit,
  backward-compatible) English BIP39 mnemonic that unlocks the store.
- `--config-fd` — supervisor JSON: `owner`, `workspace`, `admin_principal`,
  preconnected `peers`, optional `destinations`, `max_lifetime_secs`
  (default 300, range 60–86400), optional `idle_timeout_secs`.
- `--admin-fd` — a connected Unix socket for the private human channel.

Store directory must be absolute, owned by the effective user, mode `0700`.
Unlocking creates **no** authority by itself.

### Tasks, sessions, and grants

Authority is layered, and every layer must pass:

1. **Task approval** (human admin channel only) binds one principal to an
   owner, workspace, service, origin, field set, permission set, destination
   IDs, and expiry — plus optional sharing bounds
   (`share.recipients`, fields, permissions, destinations, expiry, and
   `share.allow_follow_active`).
2. **Session** — the admin channel issues a one-use, random attachment token
   bound to a principal and a task allowlist (max 32 sessions retained). The
   supervisor writes it to a private `0600` session file under a `0700`
   directory. The MCP frontend consumes the token once; identity comes from
   that server-held binding, never from tool arguments, `clientInfo`, or
   JSON identity claims. Disconnect, restart, expiry, or revocation require
   fresh issuance.
3. **Grant** — an agent that owns a record may share it with a named
   recipient, limited by fields, permissions, destination IDs, and expiry.
   Grants cannot exceed the issuer's task or sharing bounds, and agents
   cannot issue `SecretRead` grants or `AccessGrant`.

Two grant flavors matter:

| Grant | Behavior |
|-------|-----------|
| Pinned (`follow_active: false`) | Matches exactly one secret version. A username or secret edit rotates the version and invalidates the grant. |
| Follow-active (`follow_active: true`) | Stays valid for later secret versions. Requires explicit supervisor approval (`share.allow_follow_active`); defaults to denied. |

Label and notes edits bump the revision only — they do not rotate the secret
version, reset signup state, or invalidate grants.

### Private HTTPS use

`credman_use` never returns a secret to the agent. The owner resolves the
record, rechecks task + grant + session authority immediately before
dispatch, and hands the credential to a hardened curl child through private
stdin configuration — never argv, never environment.

Destinations are fixed by the supervisor in the owner config:
`id`, `service`, `origin`, `path`, `auth`, optional `ca_file`, optional
`timeouts` (defaults: connect 1000 ms, total 2500 ms). Supported auth:

| `auth` | Required fields on the record |
|--------|--------------------------------|
| `basic` | exactly `Username` + `Password` |
| `bearer` | exactly `ApiKey` |
| `{"header":{"name":"X-API-Key"}}` | exactly `ApiKey` (sent as that named header) |
| `{"query":{"param":"api_key"}}` | exactly `ApiKey` (appended as one query parameter) |

Redirects, proxies, ambient curl config (`-q`), and automatic retries are
disabled. Response bodies, headers, and curl diagnostics are discarded.
Receipts report `Accepted` (2xx), `Rejected` (3xx/4xx), `Unknown` (transport
failure, TLS failure, 5xx, timeout), or `HumanRequired` — an `Accepted`
response proves only that HTTP delivery succeeded, **not** registration or a
verified login. Uncertain outcomes are journaled and never auto-redispatched.
The owner is single-threaded: a slow destination blocks other requests until
its timeout (curl is killed one second past `total_ms`).

Note: query auth places the secret in the request URL, so the destination
may record it in access logs. Prefer header or bearer auth where the service
allows it.

### Idempotency and audit

Every mutation carries a request UUID. Reusing an ID with identical input
returns the retained result (with current authority rechecked) for at least
24 hours; after compaction the same ID is new work under current authority.
Collections cap at 10,000 entries; compaction at 8,000 keeps the store
accepting work.

Successful transitions append a bounded audit event (principal, time,
action) inside the encrypted snapshot. The human channel reads audit pages
of up to 100 events. Audit is operational history, not a tamper-evident log.

## MCP tools

Agents see exactly four tools. None of them can return a secret value.

| Tool | Agent sends | Returns |
|------|-------------|---------|
| `credman_generate` | `task`, `request`, `kind` (`Login` + `username`, or `ApiKey`), optional `policy` | Record ID + revision only |
| `credman_mutate` | `task`, `request`, `mutation`: `Patch` (metadata only), `Delete`, `Share`, `Revoke`, `ReportOutcome` | Record revision (+ grant ID) |
| `credman_metadata` | `task`, `record`, `fields` (`Label`/`Username`/`Notes` only) | Revision, signup state, approved metadata |
| `credman_use` | `task`, `usage` (`request`, `record`, `fields`, `destination`, `action: Use`) | Attempt ID + delivery status |

Generation defaults to a 32-character value from `A-Za-z0-9-_`; an optional
policy sets length 16–128, optional symbols, and required character classes.
Generation creates a vault record only — it does not create a remote account
or provision a key with any service. A generated API-key value must be
registered with its intended service separately.

Plaintext import and explicit human secret reads exist **only** on the
separate admin channel (see Offline administration below). The MCP catalog
has no read tool, secret patches and plaintext creates are denied for
workload peers, and identity fields in tool arguments are rejected.

## Quickstart

### Build

Requirements: Rust toolchain with Cargo, and curl at the system's fixed path
(`/usr/bin/curl` on Linux — never resolved through `PATH`). Linux is the
reference system; see [Platform support](#platform-support).

```bash
cargo build --release --locked
./target/release/credman --help
```

### Run the owner (supervisor contract)

`credman serve` is launched by your trusted supervisor, which owns the seed,
config, and admin socket. You do not type the seed on a command line — ever.
The supervisor transfers descriptors like this (synthetic fixture in
[`tests/bridge_support.py`](tests/bridge_support.py) shows the mechanics):

```text
credman serve --directory DIRECTORY --seed-fd SEED_FD --config-fd CONFIG_FD \
  --admin-fd ADMIN_FD --bridge-socket PATH [--create]
```

Owner config example (passed via `--config-fd`):

```json
{
  "owner": "user",
  "workspace": "project",
  "admin_principal": "human",
  "peers": [],
  "destinations": [
    {
      "id": "basic",
      "service": "example-service",
      "origin": "https://service.example.invalid",
      "path": "/basic",
      "auth": "basic"
    }
  ],
  "max_lifetime_secs": 300
}
```

An empty `peers` list requires `--bridge-socket` (the path agents attach
through). At most 16 preconnected peers and 16 destinations are accepted.

### Connect an agent

Through the human admin channel, approve the agent's task, then issue a
session (`issue_session` with principal, task UUID allowlist, expiry). Write
the returned session object to a new `0600` file under a `0700` directory,
and point the harness at the frontend:

```bash
credman mcp --session-file /private/credman/agent-a.json
```

Generate a harness config fragment (prints config only — never reads the
token, never edits live settings):

```bash
python3 examples/harness_config.py codex \
  --binary /absolute/path/to/credman \
  --session-file /private/credman/agent-a.json
```

Supported shapes: `codex`, `claude-code`, `hermes`, `grok-build`,
`opencode`. OpenCode credential use is currently **unsupported** (connection
and tool invocation unverified) — generation alone does not prove client
compatibility. See the [harness guide](docs/agent-native/HARNESS-BRIDGE.md).
Each principal needs its own session; a harness that shares one MCP process
across conversations shares that session's identity.

### Live example: allowed use vs. denied attempt

Agent A generates a login. The secret is created inside the vault; A
receives only a reference:

```json
// credman_generate → returns a reference, never the password
{ "task": "<task-uuid>", "request": "<uuid>", "kind": "Login", "username": "synthetic-user" }
// → { "ok": true, "receipt": { "record": "<record-uuid>", "revision": 1, "grant": null } }
```

A shares scoped `SecretUse` with Agent B, then B uses it. The credential
flows owner → curl → endpoint; B sees only a receipt:

```json
// Agent B: credman_use (after A's Share grant for Username+Password → basic)
{ "task": "<task-uuid>", "usage": { "request": "<uuid>", "record": "<record-uuid>",
  "fields": ["Username", "Password"], "destination": "basic", "action": "Use" } }
// → { "ok": true, "receipt": { "attempt": "<uuid>", "status": "Accepted" } }
```

Denied attempts fail closed, with no dispatch:

```json
// Agent C (no grant) tries to use the same record
// → { "ok": false, "error": "access denied" }

// Agent B tries to read the secret field as metadata
{ "task": "<task-uuid>", "record": "<record-uuid>", "fields": ["Password"] }
// → { "ok": false, "error": "access denied" }   // no credman_read tool exists

// After A revokes the grant, B's retry of the same request is still denied,
// and the endpoint receives nothing.
```

A record ID alone grants nothing. Revocation or expiry blocks all subsequent
access, including retries of previously successful requests.

### Offline administration

For backup, restore, recovery, and seed rotation — human-only, descriptor
based, no plaintext export to stdout:

```text
credman admin --directory D --seed-fd S --identity-fd I backup  --secret-fd K [--passphrase] --output-fd O
credman admin --directory D --seed-fd S --identity-fd I restore --secret-fd K [--passphrase] --backup-fd B
credman admin --directory D --seed-fd S --identity-fd I recover
credman admin --directory D --seed-fd S --identity-fd I rekey   --new-seed-fd N
```

Backups are encrypted with either the seed or a separate passphrase
(minimum 16 characters). Restore validates the full backup, refuses an
existing store image, and revokes all prior tasks and grants — fresh
approval is required afterwards. `rekey` re-encrypts under a new 12-word or
24-word seed with a fresh salt through the normal publication gate.

### Commands and exit codes

| Command | Responsibility |
|---------|----------------|
| `serve` | Own the unlocked store; handle supervisor, admin, and agent requests |
| `mcp` | Authenticate a session file; expose the four tools over stdio |
| `admin` | Offline backup / restore / recover / rekey |

Failures print `credman COMMAND: KIND` to stderr (never secret values or
config contents) and exit distinctly:

| Exit | Kind | Exit | Kind |
|------|------|------|------|
| 10 | `access denied` | 17 | `private credential generation unavailable` |
| 11 | `invalid request` | 18 | `storage publication did not occur` |
| 12 | `revision conflict` | 19 | `validated storage recovery required` |
| 13 | `request identifier reused with different input` | 20 | `invalid encrypted agent vault` |
| 14 | `trusted clock recovery required` | 21 | `agent vault is in use` |
| 15 | `capacity reached` | 22 | `unsupported operating system` |
| 16 | `private delivery unavailable` | 0 | success (including lifetime/idle exit and shutdown) |

## Security model

Enforced boundaries, in brief (full detail in
[SECURITY.md](SECURITY.md) and the
[threat model](docs/agent-native/THREAT-MODEL.md)):

- **Encryption** — Argon2id-derived 256-bit keys from a 24-word (256-bit,
  recommended) or 12-word (128-bit, backward-compatible) English BIP39 seed
  (new images: 64 MiB, 3 iterations, 1 lane; headers requesting under 19 MiB
  are rejected) with AES-256-GCM, random 16-byte salt, fresh 12-byte nonce
  per image. Header v3 binds magic, version, KDF params, and salt as
  associated data. v2 images still open and are rewritten as v3 on next
  publication.
- **Files** — store dir `0700`, files `0600` regular single-link, symlinks
  never followed, exclusive owner lock held for the whole session,
  temp-file + fsync + atomic rename + directory sync publication. Ambiguous
  publication freezes access for explicit human recovery instead of reusing
  stale authority.
- **Authorization** — checked immediately before private delivery, after
  durable intent publication. Cached results also require *current*
  authority. A trusted-clock high-water mark tolerates backward steps up to
  5 seconds; larger steps freeze the vault until human recovery.
- **Input discipline** — bounded length-prefixed JSON with duplicate-key,
  depth, schema, and deadline checks; identity-widening fields rejected;
  oversized or poisoned channels close.

Trusted components: the supervisor, your OS account, the kernel, the
`credman` binary, and each configured HTTPS destination. Possession of both
seed and store permits offline access; losing the seed without a backup
secret makes that copy unrecoverable.

## Limitations — read this before relying on it

- **No host isolation.** A host-capable agent running under your Unix UID
  can steal readable session files or inspect processes. Session identity
  is *not* OS isolation, and credman does not sandbox workers. Hostile-
  worker isolation requires an external supervisor/launcher (for example a
  wardend-style host sandbox) that enforces the worker boundary in the
  actual launch path; no per-worker memory/PID/CPU quotas are enforced here.
- **Not a service.** No background daemon installation, remote vault API,
  website signup automation, or upstream credential rotation. Generation
  does not create accounts. Revocation cannot recall a value already
  delivered to a destination or rotate a remote password.
- **Bounded lifetime.** The owner stops admitting requests after
  `max_lifetime_secs` (default 300 s, max 86400 s) or an optional idle
  timeout, exiting successfully. Sessions cannot outlive the owner and
  never reconnect automatically.
- **Single-threaded delivery.** One HTTPS request at a time; a destination
  timeout (up to 30 s + 1 s kill margin) blocks every other request.
- **Local-filesystem guarantees only.** No power-loss proof, rollback
  resistance, or tamper-evident audit log; storage deletion is not
  prevented. Verification uses synthetic credentials and private loopback
  endpoints — see [Platform support](#platform-support) for per-OS
  differences.

## Platform support

The runtime requires a Unix-like OS. Linux is the reference target
(isolated checks run there; Bubblewrap needs unprivileged user namespaces).
macOS unit tests and acceptance scenarios have been run. FreeBSD, NetBSD,
OpenBSD, DragonFly, illumos, and Android share the backend and compile but
have not been run (curl paths unverified). On Windows and other systems the
program builds, and `serve`/`mcp`/`admin` exit 22
(`unsupported operating system`) before reading any seed.

The curl path is fixed per OS — `/usr/bin/curl` on Linux and macOS — and is
never looked up through `PATH`; if curl is missing there, private delivery
fails as unavailable. One consequence on macOS: `/tmp`, `/var`, and `/etc`
are symlinks, so use `/private/tmp`, `/private/var`, `/private/etc`, and
keep CA files under directories that are not group/world-writable. Full
matrix in the [runtime reference](docs/agent-native/AGENT-RUNTIME.md).

## Development and testing

Unit tests (any Unix):

```bash
cargo test --locked
```

Isolated checks (Linux; needs Python 3, Bubblewrap, rustup). Builds and
tests run offline in a Bubblewrap sandbox with a synthetic home and private
loopback network; fetch locked dependencies once into a dedicated cache
outside the repository:

```bash
python3 scripts/check-isolated.py --work-dir /absolute/path/to/credman-checks --fetch
python3 scripts/check-isolated.py --work-dir /absolute/path/to/credman-checks test --release
python3 scripts/check-isolated.py --work-dir /absolute/path/to/credman-checks clippy --all-targets -- -D warnings
python3 scripts/check-isolated.py --work-dir /absolute/path/to/credman-checks --agent-program-tests
python3 scripts/check-isolated.py --work-dir /absolute/path/to/credman-checks --workload-tests
python3 -B tests/check_isolated_runner.py
python3 -B scripts/check-docs.py
```

`scripts/check-docs.py` also fails if a helper under `scripts/`, `tests/`, or `examples/` is unreferenced, or if generated Python bytecode is present in the tree.

Acceptance checks drive real MCP subprocesses against one durable owner and
synthetic HTTPS endpoints — generation, sharing, revocation, session
boundaries, TLS validation, uncertain delivery, backup/restore, and human
reauthorization. The controller records source and executable hashes per run.

## Documentation

- [Security model](SECURITY.md) — trusted components, storage, disclosure
- [Threat model](docs/agent-native/THREAT-MODEL.md) — attacker attempts and controls
- [Runtime reference](docs/agent-native/AGENT-RUNTIME.md) — bootstrap, protocols, exit codes
- [Harness guide](docs/agent-native/HARNESS-BRIDGE.md) — sessions, config, lifecycle

## Reporting issues

Do not include seeds, passwords, vault images, or other credentials in a
public report. Provide a minimal reproduction with synthetic data, plus OS,
filesystem, supervisor, and worker-boundary details.
