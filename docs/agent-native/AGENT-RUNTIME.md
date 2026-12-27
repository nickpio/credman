# Runtime reference

Credman runs on Unix-like systems as one durable vault owner with authenticated Unix-socket admission and MCP stdio frontends. A trusted supervisor supplies the unlock material, configuration, and private human administration channel.

## Platform support

One backend serves every Unix-like system. Windows and other systems have no backend: the program builds, and each command exits 22 before it reads a seed or opens storage.

| System | curl path | Status |
|--------|-----------|--------|
| Linux | `/usr/bin/curl` | Reference system. The isolated checks in the README target it |
| macOS | `/usr/bin/curl` | Unit tests and the acceptance scenarios have been run |
| FreeBSD | `/usr/local/bin/curl` | Compiles. Not run. curl path unverified |
| NetBSD | `/usr/pkg/bin/curl` | Compiles. Not run. curl path unverified |
| illumos | `/usr/bin/curl` | Compiles. Not run. curl path unverified |
| Android | `/system/bin/curl` | Compiles. Not run. curl path unverified |
| OpenBSD, DragonFly | `/usr/local/bin/curl` | Not compiled or run. curl path unverified |
| Solaris | `/usr/bin/curl` | Not compiled or run. curl path unverified |
| Windows, others | none | Compiles. Commands exit 22 |

The curl path is fixed per system and is never looked up through `PATH`. If curl is not at that path, private HTTPS use fails with `private delivery unavailable`.

Every path the runtime checks is walked without following symlinks. On macOS, `/tmp`, `/var`, and `/etc` are symlinks, so use `/private/tmp`, `/private/var`, and `/private/etc`. A CA file must also sit under directories that are not group or world writable, which excludes `/private/tmp`.

Outside Linux, the full `--bridge-socket` path must fit a Unix socket address, about 104 bytes on macOS and the BSDs. Linux addresses the socket through its directory descriptor, so only the file name counts there.

Process hardening and socket anchoring differ by system. The [threat model](THREAT-MODEL.md#differences-between-operating-systems) lists what each system enforces.

## Commands and bootstrap

```text
credman serve --directory DIRECTORY --seed-fd SEED_FD --config-fd CONFIG_FD --admin-fd ADMIN_FD [--create] [--bridge-socket PATH]
credman mcp --session-file PATH
```

`DIRECTORY` is an existing absolute directory, owned by the effective user with mode `0700`. `--create` initializes a store without replacing state. A seed is a 24-word (256-bit, recommended for new vaults) or 12-word (128-bit, supported for existing vaults) English BIP39 mnemonic supplied through a private descriptor. The descriptor arguments identify resources already opened by the supervisor; they do not contain secret values.

Seed, configuration, and administration descriptors must be distinct and above stdin, stdout, and stderr. Administration and workload sockets cannot alias. Input descriptors close after reading, unlisted descriptors close, and retained descriptors are close-on-exec.

The configuration descriptor contains a JSON object with these fields:

| Field | Content |
|-------|---------|
| `owner` | User-selected owner identity |
| `workspace` | Scope shared by this store's tasks and records |
| `admin_principal` | Identity assigned to the private human channel |
| `peers` | Preconnected workload sockets, each with `fd` and `principal` |
| `destinations` | Optional list of fixed HTTPS consumers, defaulting to empty |
| `max_lifetime_secs` | Optional request-admission window in seconds. Default 300. Accepted range 60 through 86400 |
| `idle_timeout_secs` | Optional inactivity window in seconds. Same accepted range, and it cannot exceed `max_lifetime_secs`. Omitted means the owner does not stop for inactivity |

An empty `peers` list requires `--bridge-socket`. At most 16 preconnected peers and 16 destinations are accepted. A bridge socket resides under an owned mode-`0700` directory. Unknown configuration fields are rejected. Values outside the lifetime range are rejected.

Each destination has `id`, `service`, `origin`, `path`, `auth`, optional `ca_file`, and optional `timeouts`. The HTTPS origin and service must match the task approval. An origin is `https://` plus a DNS name, a canonical IPv4 address, or a bracketed canonical IPv6 address, with an optional non-zero port. `https://api.example.com`, `https://127.0.0.1:8443`, and `https://[2001:db8::1]:443` are accepted. Zone IDs and non-canonical spellings are rejected.

`auth` is `basic`, `bearer`, `{"header":{"name":"HEADER"}}`, or `{"query":{"param":"NAME"}}`. Basic requires exactly `Username` and `Password`. Bearer, header, and query require exactly `ApiKey`. A header destination sends that value as the named request header, with no scheme prefix. The name is an RFC 7230 token of 1 to 128 characters. It cannot be `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Cookie`, `Set-Cookie`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Expect`, or any `Proxy-*` name. A query destination appends one parameter through curl's private configuration. The secret is not placed in argv or the environment. It is part of the request URL, so the destination can record it in access logs.

`timeouts` defaults to `connect_ms` 1000 and `total_ms` 2500 when omitted. `connect_ms` must be from 100 through 10000, `total_ms` from 500 through 30000, and connect must be less than total. The owner kills curl if it is still running one second after `total_ms`. The owner is single-threaded and serves one request at a time, so that wait blocks every other request.

The optional CA file requires an absolute nonsymlinked path whose file and ancestors have trusted ownership and no group or world write permissions.

The owner serializes human control before workload processing. It stops admitting requests when `max_lifetime_secs` elapses, or sooner when `idle_timeout_secs` elapses with no administration or peer request. Session admission counts as a peer request. Reaching either limit is a successful exit. An in-flight operation and its bounded reply may finish afterward. Session expiry cannot pass the owner deadline.

## Human administration channel

Administration uses a connected private Unix socket, separate from agent connections. Messages contain a four-byte big-endian length followed by a JSON payload, with a maximum payload of 65,536 bytes.

| Operation | Arguments | Effect |
|-----------|-----------|--------|
| `status` | None | Return non-secret operational counts, session census, and deadline |
| `approve` | `approval` | Persist a task approval |
| `revoke_task` | `task` | Revoke task authority and dependent grants |
| `issue_session` | `principal`, `tasks`, `expires_at` | Issue a private one-use attachment credential |
| `revoke_session` | `session` | Invalidate attachment or active session authority |
| `import_secret` | `task`, `request`, `kind`, `values` | Import credentials under an approved task |
| `read_secret` | `task`, `record`, `fields` | Return authorized values with `permission: secret.read` |
| `mutate` | `task`, `request`, `mutation` | Apply a scoped mutation; human `Share` may include `SecretRead` and human `Patch` may update secret fields |
| `audit` | Optional `offset` | Return up to 100 safe events, plus `total` and `has_more` |
| `list_tasks` | Optional `offset` | Return up to 100 task approvals in this owner and workspace |
| `list_records` | Optional `offset` | Return up to 100 record descriptions, never field values |
| `list_grants` | Optional `offset` and `record` | Return up to 100 grants, optionally for one record |
| `list_sessions` | Optional `offset` | Return up to 100 retained sessions, never tokens |
| `shutdown` | None | Acknowledge and stop the owner |

A task approval contains `id`, `owner`, `principal`, `workspace`, `service`, `origin`, `fields`, `permissions`, `destinations`, `expires_at`, and optional `share`. Sharing bounds specify permitted recipients, fields, permissions, destinations, and expiry. Unlocking and session issuance create no task authority.

The human channel can also submit `generate`, `metadata`, and `use` under approved human-task scope. Human identity is established by the supervisor's channel binding. JSON labels do not authenticate an arbitrary host process.

`status` reports counts and the 10000 capacity for tasks, records, grants, request receipts, deliveries, and audit events. Record counts distinguish live and deleted entries. It also reports live and pending session counts against the 32 session capacity, whole seconds until the owner stops admitting requests, whether the vault is frozen or blocked pending recovery, and whether the trusted clock is frozen. Live sessions are attached and unexpired. Pending sessions are issued and unexpired. The response contains no secret or metadata values.

`list_tasks`, `list_records`, `list_grants`, and `list_sessions` use the same pagination as `audit`: at most 100 entries, plus `total` and `has_more`. A page is shorter when that is what fits in one 65,536-byte frame. The next `offset` is the number of entries already returned. Entries outside the administration owner and workspace are omitted. An oversized single entry returns `capacity reached`.

Task entries are the stored approval plus `revoked`. Record entries are `id`, `service`, `origin`, `kind`, `revision`, `secret_version`, `deleted`, `signup`, `created_by`, and `task`. They never include field values. Metadata remains available only through an authorized task-scoped read. Grant entries are `id`, `record`, `recipient`, `fields`, `permissions`, `destinations`, `expires_at`, `follow_active`, `revoked`, `version`, and `issuer_task`. Session entries are `id`, `principal`, `tasks`, `expires_at`, and `attached`. They never include the token or its digest. Task, record, and grant listings are refused while the vault is frozen or blocked. Session listing remains available. `status` still returns so the supervisor can see that condition.

## Sessions and MCP

`issue_session` returns a private `session` object with `id`, `socket`, `token`, and `expires_at`. It requires a nonempty task UUID allowlist, a principal distinct from the administrator, and a future expiry within the owner lifetime. Every task must already exist for that principal in this owner and workspace, and it must be unexpired and unrevoked. Otherwise the owner returns `invalid request` and retains no session. Later requests still pass the core task, grant, and session checks. At most 32 sessions are retained.

The supervisor writes the object into a new owned mode-`0600` regular single-link file under an owned mode-`0700` directory. The token must stay outside harness configuration, argv, environment variables, chat, and logs.

The frontend validates the session file and owner endpoint, then attaches using the token. Its stdin deadline is the session `expires_at`, bounded by the same 86400-second maximum as the owner. It does not keep a separate fixed 300-second lifetime. The owner consumes the token once and binds the connection to its server-held principal, scope, task allowlist, and deadline. Disconnect, restart, expiry, and revocation require fresh issuance. MCP `clientInfo` and tool arguments cannot select identity.

The frontend implements newline-delimited JSON-RPC for `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`. Supported negotiated protocol versions are `2024-11-05` and `2025-11-25`. Stdout carries protocol messages only.

## Exit codes

A failed `serve`, `mcp`, or `admin` command prints `credman COMMAND: KIND` to stderr and exits with the code below. `KIND` is the error text in the table. It does not include secret values, tokens, or configuration contents. Reaching the lifetime or idle limit, or an acknowledged shutdown, exits 0. Usage errors from the command parser are not vault failures and keep the parser's own status.

| Exit | Kind |
|------|------|
| 10 | `access denied` |
| 11 | `invalid request` |
| 12 | `revision conflict` |
| 13 | `request identifier reused with different input` |
| 14 | `trusted clock recovery required` |
| 15 | `capacity reached` |
| 16 | `private delivery unavailable` |
| 17 | `private credential generation unavailable` |
| 18 | `storage publication did not occur` |
| 19 | `validated storage recovery required` |
| 20 | `invalid encrypted agent vault` |
| 21 | `agent vault is in use` |
| 22 | `unsupported operating system` |

## Agent requests

Agent channels use the same bounded length-prefixed JSON framing as administration. Duplicate keys, unknown fields, malformed data, excessive nesting, invalid lengths, and transport deadline violations are rejected. MCP maps its four tools to these operations:

| MCP tool | Native operation | Arguments |
|----------|------------------|-----------|
| `credman_generate` | `generate` | `task`, `request`, `kind`, optional `username` |
| `credman_mutate` | `mutate` | `task`, `request`, `mutation` |
| `credman_metadata` | `metadata` | `task`, `record`, `fields` |
| `credman_use` | `use` | `task`, `usage` |

`generate` accepts kind `Login` with a public username or `ApiKey` without a username. The owner generates a private value and returns a record receipt. The default is 32 characters from `A-Za-z0-9-_`. An optional policy sets the length from 16 to 128, can add symbols, and can require every included character class. Sampling stays uniform, including alphabets whose size is not a power of two. MCP exposes the same optional policy. Reusing the same request UUID and specification returns the same receipt under current authority for at least 24 hours. Once compacted, the same UUID is a new operation if still authorized. Changed specifications conflict while the receipt is retained.

Agent mutations are externally tagged `Patch`, `Delete`, `Share`, `Revoke`, or `ReportOutcome` objects. Record mutations use expected revisions. Patches from an agent accept metadata only. A label or notes patch advances the revision without changing the secret version, signup state, or existing grants. A username or secret field patch rotates the credential version, returns signup to pending, and invalidates pinned grants. Agent-created read grants, plaintext creation, and secret patches are rejected. `follow_active` grants remain valid for the issued secret version and later rotations; pinned grants match one version. Agent-issued `follow_active` grants require the supervisor to explicitly set `share.allow_follow_active` in the task approval; it defaults to false. Outcome reports are untrusted and cannot establish a verified login.

`metadata` accepts approved `Label`, `Username`, and `Notes` fields. The response includes the record revision, signup state, and those nonsecret values. Agent requests have no plaintext secret-read operation. Explicit human reads use the administration channel.

The owner keeps a trusted-clock high-water mark. A backward step of at most five seconds does not freeze the vault or move that mark backward; expiry checks use the mark. A larger backward step freezes access until human recovery.

`usage` contains `request`, `record`, `fields`, `destination`, and `action`. Only action `Use` is supported. Basic destinations require exactly `Username` and `Password`. Bearer, header, and query destinations require exactly `ApiKey`.

The owner prepares curl from its [fixed system path](#platform-support) before final authorization, then supplies credentials through private stdin for a fixed verified-HTTPS GET. Agents cannot choose the URL, headers, CA file, or command. Redirects, ambient curl configuration, proxies, and automatic retries are disabled. Response bodies, headers, and curl stderr are discarded. A receipt contains an attempt ID and delivery status, without secret values.

Task, grant, and attached-session authority are checked immediately before delivery, after durable intent publication. Expiry at that boundary cancels dispatch. Cached responses also require current authority. `Accepted` describes HTTP delivery, without proving registration or a verified login. An uncertain outcome is not automatically redispatched.

## Offline administration

```text
credman admin --directory DIRECTORY --seed-fd SEED_FD --identity-fd IDENTITY_FD backup --secret-fd SECRET_FD [--passphrase] --output-fd OUTPUT_FD
credman admin --directory DIRECTORY --seed-fd SEED_FD --identity-fd IDENTITY_FD restore --secret-fd SECRET_FD [--passphrase] --backup-fd BACKUP_FD
credman admin --directory DIRECTORY --seed-fd SEED_FD --identity-fd IDENTITY_FD recover
credman admin --directory DIRECTORY --seed-fd SEED_FD --identity-fd IDENTITY_FD rekey --new-seed-fd NEW_SEED_FD
```

The identity descriptor contains trusted `owner`, `principal`, and `workspace` values. Inputs are distinct transferred resources. Backup output requires an empty private regular file or private pipe and cannot alias an input. Ordinary admin stdout contains no backup or plaintext bytes. Seed and backup-secret text inputs are capped at 4096 bytes, identity at 64 KiB, and encrypted backup input at 32 MiB. Passphrases require at least 16 characters.

Backups use either a seed or a separate passphrase. A destination store can use a different seed. Restore validates the complete backup and creates a fresh store without overwriting state. It preserves records and request receipts while revoking retained tasks and grants.

After restore or recovery, approve fresh human and recipient tasks. Use the human task to grant access to an existing record before reading or using it. Recovery requires matching human scope, the seed, and valid retained encrypted evidence. It settles unfinished delivery conservatively and revokes authority.

`rekey` checks the same human scope, validates the new 12-word or 24-word mnemonic, and re-encrypts the current image with a fresh salt (including upgrading a 12-word vault to a 24-word seed). Publication uses the normal intent gate. After an interrupted rekey, run `recover` with the new seed. The previous seed cannot open the replacement image.

## Storage

The store retains `state.v2`, `owner.lock`, and publication or recovery evidence such as `pending.v2` and `recovery.v2`. One owner holds the exclusive advisory lock throughout its session. Publication uses private unique temporary files, file sync, atomic publication, and directory sync. Snapshot schema 3 keeps a per-record baseline for revisions whose receipts were compacted. Schema 2 snapshots still decode. Compaction runs when a collection reaches 8,000 entries, every 32 generations, or when a receipt or completed delivery is outside the 24-hour retry window. It removes aged receipts, completed deliveries, revoked or expired grants, deleted records that nothing references, and expired or revoked tasks that nothing references, while keeping at least one task so the owner binding survives. Audit entries that pointed at removed requests, records, or tasks are dropped. Store header version 3 binds the header as associated data. Version 2 images still open and are republished as version 3. Accepted Argon2id memory is at least 19 MiB. A publication that only moves `last_time` forward by less than 60 seconds is skipped; the in-memory high-water may lead the sealed value until the next durable write. `clock_frozen` is always published immediately.

Ambiguous publication freezes access for explicit recovery. Never delete lock or recovery evidence to force access. See [security](../../SECURITY.md) for filesystem assumptions, key custody, and recovery limits.
