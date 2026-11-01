# agentic-bees development guide

The Rust development tree adds sector-anchor matching, a persistent SQLite index, a resumable foreground service and optional allocation-tree discovery. The historical [upstream README](upstream-bees-README.md) describes a different implementation; its C++ source is not included. Full upstream parity is still unfinished; in particular there is no residual-reference rewrite/cost optimizer. The installed v0.1.0 package does not automatically gain the development tree's features. See the [README service examples](../README.md#resumable-service-and-allocation-discovery).

## Platform and permissions

The current supported target is Linux x86_64, using Btrfs and the Linux `openat2` syscall (kernel 5.6 or newer). `inspect` can report filesystem information for a non-Btrfs path; `scan` and `apply` require Btrfs. Build with Rust 1.88 or newer and the committed lockfile:

```sh
cargo build --locked --release
cargo test --locked
```

No deduplication runs during these local unit tests. Jev HTTP tests use local mocks only. Filesystem operations need normal read/traverse permissions, plus write access for destination files during apply; the kernel may impose additional filesystem restrictions. Do not add `sudo` automatically. Establish the authorized root and necessary access first.

## CLI commands

All operational results are JSON. CLI failures return a nonzero exit status and an error message. The MCP transport reserves stdout for protocol messages and writes diagnostics to stderr.

| Command | Behavior |
| --- | --- |
| `inspect PATH` | Canonicalize an existing path and report Btrfs status, filesystem block size, available and total bytes. Does not scan or apply. |
| `scan ROOT [OPTIONS]` | Read a bounded portion of a Btrfs tree and emit a full Plan. Does not apply. |
| `apply PLAN` | Load a saved Plan and attempt each deduplication range. Requires explicit authorization to mutate extent mappings. |
| `decide PLAN` | Send sanitized aggregate state to Jev and print advisory JSON. Does not execute the recommendation. |
| `run ROOT --state FILE [OPTIONS]` | Execute a finite sequence of bounded scans, optionally applying each batch with explicit `--apply`. |
| `service start ROOT --state-dir DIR [--max-passes N] [--continuous] [--apply]` | Foreground service with SQLite hints, durable pending work and explicit limits. |
| `service status\|pause\|resume\|stop\|plan DIR` | Inspect state, enqueue controls or export the saved Plan. |
| `allocations PATH [--references]` | Bounded filesystem allocation inventory and optional revalidated backrefs; needs privilege. |
| `extents FILE` | Read a file's extent mappings and compression metadata; needs privilege. |
| `mcp --root ROOT [--root OTHER] [--enable-apply] [--enable-inventory]` | Serve five tools with separate host gates for mutation and filesystem inventory. |

Plans and state files, their neighboring lock files, and redirected stdout must live **outside the scanned tree**. Otherwise the scanner can read its own changing output or state. The CLI checks `scan --output`, `scan --resume`, and run state/lock paths and rejects locations inside the scanned root or existing symlink paths. Shell redirection is outside that check, so choose its location explicitly. Create the parent directory first. Plans contain paths, file hashes, identities, warnings, and a retained hash index; treat them as private local data. CLI plan loading is capped at 64 MiB.

### Scan options and limits

| Option | Default | Accepted range or meaning |
| --- | --- | --- |
| `--max-files` | `10000` | `1..=1000000`, per invocation; directory entries have a separate budget. |
| `--max-bytes` | `268435456` (256 MiB) | At least `block_size`, at most `68719476736` (64 GiB), per invocation. Other time, file, entry and candidate budgets may stop a batch sooner. |
| `--max-seconds` | `30` | `1..=3600`, cooperative elapsed-time budget. |
| `--block-size` | `131072` (128 KiB) | Maximum coalesced candidate length, `4096..=1048576`, a multiple of 4096 and filesystem sector size. |
| `--after` | absent | Absolute traversal cursor inside the root; starts a fresh hash index unless a resume Plan is supplied. Prefer `--resume` for continuation. |
| `--resume` | absent | Saved full Plan retaining cursor, partial-file state, and hash index. Root, version, and block size must match. |
| `--output` | absent | Atomically save the full Plan; also print it to stdout. Only available on `scan`. |
| `--index` | absent | `scan` only: SQLite anchor hints in a private directory outside ROOT. |
| `--extent-scan` | false | Allocation/backref discovery at a complete authorized subvolume root; requires kernel privilege. |

The pathname scanner visits paths in lexical order and hashes filesystem-sector anchors (4 KiB on typical Btrfs filesystems). It rereads source bytes and merges contiguous matching anchors up to `--block-size`. Only aligned ranges become candidates; unaligned tail bytes still count toward `bytes_hashed`. Each Plan holds at most 65,536 candidates and 65,536 in-plan hash entries. `scan --index PATH` retains additional anchors in SQLite; the service uses `STATE_DIR/anchors.sqlite` automatically. Index hits always undergo identity and byte checks. Directory entries are limited separately and the pending directory frontier is capped at 100,000 paths. Extremely wide or slow directory enumeration can return an error rather than a resumable Plan; select a narrower root.

These budgets do not interrupt a blocked filesystem call and are not a hard wall-clock service deadline. Traversal skips other devices and does not follow symlinks. Repeated hard links to the same inode are not separate duplicate candidates. Sector-aligned shifts are supported; shifts smaller than the filesystem sector and index eviction can still miss matches. `complete: true` means traversal completed for that pass; warnings or discovery limits can still leave duplicates undiscovered.

### Review and resume

A Plan includes `version`, `root`, `block_size`, per-invocation counters, `complete`, `stop_reason`, `warnings`, `candidates`, retained `index`, `next_after`, and partial-file resume fields. Keep all fields when saving or passing it back. A candidate contains source and destination paths, offsets and identities, length, and BLAKE3 hash.

```sh
# Choose a state path outside /srv/dedupe-data.
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/agentic-bees"
mkdir -p "$state_dir"
agentic-bees inspect /srv/dedupe-data
agentic-bees scan /srv/dedupe-data --max-files 1000 \
  --max-bytes 67108864 --max-seconds 10 --block-size 131072 \
  --output "$state_dir/batch-1.json"
```

Review candidate paths/ranges, warnings, completion status, and why scanning stopped. `complete: false` does not invalidate the batch. Application does not require complete traversal. If this batch should be applied, explicitly authorize that action and apply it before continuing, or keep a separate copy of the batch. Continuing returns new candidates; old candidates are not accumulated:

```sh
# Only after authorization for this exact plan/scope.
agentic-bees apply "$state_dir/batch-1.json"

agentic-bees scan /srv/dedupe-data --max-files 1000 \
  --max-bytes 67108864 --max-seconds 10 --block-size 131072 \
  --resume "$state_dir/batch-1.json" --output "$state_dir/batch-2.json"
```

Do not replace resume with `--after` if you need the retained index or partial-file progress. Use the same block size and root for every continuation. A changed partially scanned file restarts from the beginning rather than trusting its old offset. Resume does not grant permission to apply.

### Application results

Apply validates canonical root, bounded/aligned ranges, file device/inode/size/timestamps, and content hashes, then calls `FIDEDUPERANGE`. It changes extent sharing and may partially succeed before an error. It is not a transaction and does not offer undo. A changing source or destination can make a Plan stale; rescan rather than bypassing validation.

Results include `bytes_deduped`, `errors`, and per-range results with `same`, `differs`, or `error` status. CLI apply exits unsuccessfully when `errors` is nonzero. Inspect every status: `differs` is not counted as an execution error. An error after partial kernel progress can leave changes in place even though that range's processed bytes are not included in the successful aggregate.

`bytes_deduped` counts kernel-processed **logical bytes**, including ranges that may already share extents. It does not measure physical disk savings. Compression, existing reflinks/snapshots, metadata allocation, and filesystem accounting affect actual space use; use separate filesystem measurements if physical savings matter.

### Explicit finite run

```sh
agentic-bees run /srv/dedupe-data --state "$state_dir/run.json" \
  --cycles 3 --interval 60 --max-files 1000 \
  --max-bytes 67108864 --max-seconds 10 --block-size 131072
```

`--cycles` defaults to 1 and must be positive. `--interval` defaults to 60 seconds and is used only between cycles. Each cycle saves the new Plan and emits a JSON summary. An existing state file resumes that root/index; after a completed pass, a later cycle begins another pass with retained index state. The lock path is the state filename with `.lock` appended (for example, `run.json.lock`), using an exclusive advisory lock to prevent concurrent runs using that state. Keep both files outside the root.

Run rejects `--resume` and `--after`; continuation comes from `--state`. Without `--apply`, it only discovers. With `--apply`, the caller explicitly authorizes applying every newly generated batch within the chosen finite run. Run is deterministic control flow: it does not call Jev, start a daemon, install a timer, or continue indefinitely.

### Optional Jev advice

```sh
# Provision JEV_API_KEY in the environment using your credential mechanism.
agentic-bees decide "$state_dir/batch-1.json"
```

This command calls `POST https://api.typesafe.ai/v1/systemone` by default and can incur provider usage charges. `JEV_MODEL` defaults to `jev-latest`; `JEV_BASE_URL` defaults to `https://api.typesafe.ai/v1`. Custom endpoints require HTTPS; HTTP is allowed only for loopback gateways and local testing. Credentials in URLs, query strings, fragments, and redirects are rejected. Connect timeout is 5 seconds, request timeout is 15 seconds, and responses are capped at 64 KiB.

Only a fresh allowlist of numeric counters and the boolean completion flag is sent. Candidate count/bytes and warning count are derived locally from the Plan. Paths, hashes, file identities, warning text, arbitrary strings, and file contents are excluded. The validated reply has exactly this result shape:

```json
{
  "choice": "scan_more",
  "confidence": 0.7,
  "probabilities": {"scan_more": 0.7, "apply_plan": 0.2, "stop": 0.1},
  "advisory_only": true
}
```

The only choices are `scan_more`, `apply_plan`, and `stop`. `apply_plan` is rejected for an empty candidate batch. The recommendation never authorizes execution, changes MCP permissions, or feeds an automatic apply loop. No Jev MCP tool is exposed in v0.1.0.

#### Using a local Magpie gateway

When Magpie already has a `typesafe` provider with the `jev-latest` model, configure the client with:

```sh
export JEV_BASE_URL='http://127.0.0.1:3425/v1'
export JEV_MODEL='typesafe/jev-latest'
export JEV_API_KEY='magpie'
```

The client appends `/systemone` to the base URL. Magpie routes the provider-prefixed model to `typesafe` and forwards `jev-latest` using its internally managed provider credentials. The `magpie` token is a nonsecret placeholder for direct loopback access; it is not a TypeSafe API key. This example assumes the gateway is running locally at its default port. It does not configure access through a proxy or from another computer.

To keep these defaults locally, save the following in `~/.config/agentic-bees/jev.env`:

```sh
# Explicit environment values take precedence over these defaults.
export JEV_BASE_URL="${JEV_BASE_URL:-http://127.0.0.1:3425/v1}"
export JEV_MODEL="${JEV_MODEL:-typesafe/jev-latest}"
export JEV_API_KEY="${JEV_API_KEY:-magpie}"
```

Load it in the shell that will launch the CLI:

```sh
source "$HOME/.config/agentic-bees/jev.env"
```

The binary reads process environment variables; it does not load this file itself. Sourcing affects that shell and subsequently launched children, not already running parent processes. For direct TypeSafe access instead, explicitly set all three variables to the direct endpoint, unprefixed model, and your securely provisioned provider key before loading these defaults.

Setting or loading these variables sends no request. Only an explicit `decide PLAN` call requests advice, and the provider can charge for it even through Magpie. `inspect`, `scan`, `apply`, `run`, and MCP do not call Jev. Advice remains optional and never authorizes application.

## MCP stdio integration

Start a read-only server with narrowly scoped existing absolute roots:

```sh
agentic-bees mcp --root /srv/dedupe-data
```

[../examples/mcp.json](../examples/mcp.json) uses the common `mcpServers` configuration shape. Replace the binary/root with paths appropriate to the MCP host and create or select the authorized root first. The server starts no TCP listener. Stdout belongs exclusively to MCP; configure host diagnostics on stderr.

The host can repeat `--root` to grant multiple roots. It can add `--enable-apply` only when mutation within that scope has been authorized. Apply remains listed in read-only mode but every call is denied. Client-declared roots, submitted Plan fields, and tool arguments cannot enable apply or expand the host's roots. Operational paths must exist, be absolute, and resolve within an allowed root. Deleted continuation hints are accepted only as absolute, symlink-free paths within the scan root; they never authorize opening outside it and are revalidated when used. Submitted plans and queued extent paths are reauthorized; the engine also uses beneath-root/no-symlink opens. Filesystem-wide `allocations` and `scan` with `extent_scan: true` require host `--enable-inventory`; a client cannot set that gate. `extents` reports one authorized file's mappings.

Tool argument examples below are argument objects, not full JSON-RPC envelopes:

```json
{"path": "/srv/dedupe-data"}
```

`inspect` accepts that object. `scan` takes **flattened** options, with no enclosing `options` property:

```json
{
  "root": "/srv/dedupe-data",
  "max_files": 1000,
  "max_bytes": 67108864,
  "max_seconds": 10,
  "block_size": 131072,
  "after": null,
  "resume": null
}
```

Supply all numeric options; CLI defaults are not MCP argument defaults. To continue, set `resume` to the **entire previous Plan object**, keep the matching root/block size, and leave `after` null. Resume is not a pathname or JSON-encoded string. Scan returns the Plan as both JSON text content and `structuredContent`.

For `apply`, send an object with one property, `plan`, whose value is that full Plan object. It is not a path or string. The host gate is independent of the Plan; there is no client `enable_apply` argument. Application can partially succeed and the host must inspect structured `errors` and range statuses even when the tool call itself completed without a protocol error. Authorization and execution failures are returned as tool errors.

## Local Arch package

[../packaging/arch/PKGBUILD](../packaging/arch/PKGBUILD) builds this local repository checkout. It has no remote archive source and is not a standalone downloaded PKGBUILD: `../../Cargo.toml`, the lockfile, sources, and docs must remain present relative to `packaging/arch`. The package conflicts with `bees` as an explicit replacement choice; it does not claim to provide upstream bees behavior.

Populate Cargo's dependency cache once when network access is intended, then package offline:

```sh
# From the repository root; this fetches dependencies but performs no API calls.
cargo fetch --locked
cd packaging/arch
makepkg
```

Build and test use `--offline --locked` and the manifest at `../../Cargo.toml`, with the normal repository `target` directory. The recipe packages `/usr/bin/agentic-bees`, the license, README/guide/upstream README, the companion skill under `/usr/share/agentic-bees/skills/agentic-bees`, and the MCP example under `/usr/share/doc/agentic-bees/examples`. It installs no daemon or scheduled jobs and grants no filesystem access. Review the generated package before choosing whether to install it; building does not install it.

## Deliberate limits

The development tree supports `--extent-scan` at a complete authorized subvolume root, using allocation discovery and revalidated file references. It preserves unfinished allocation/task queues in `extent_state`, and reports outside-root, unsupported and empty ranges under its `skipped` counters. Only regular initialized extents with supported encoding are read, through logical file offsets. It excludes inline, preallocated, hole and unaligned EOF ranges, never expands to other subvolumes/snapshots, and uses bounded all-or-error backref/path buffers. Tree searches require kernel privilege; ordinary `scan` remains available without that privilege. A frozen transaction window is a live leaf filter, not a snapshot, so concurrent changes can require a rescan.

`service start` adds durable pending-plan replay, a private SQLite anchor database, explicit finite/continuous limits, pause/resume/stop/status, average scan-byte pacing and a load gate. Known apply failures retain pending work and do not advance the successful cursor. Interrupted application may be replayed or rejected as stale. Nothing installs startup persistence, calls a model automatically or removes user files.

There is still no all-reference allocation reclamation planner, residual-reference rewrite, compression cost optimizer, filesystem event monitor or claim of upstream bees parity. Host root policy limits MCP paths; filesystem-wide allocation metadata requires separate `--enable-inventory`, and mutation requires separate `--enable-apply`. These policies are not a general process sandbox. Keep plans local and make mutation decisions within explicit authorization.
