# agentic-bees

**v0.1.0** is a small Rust implementation of bounded, agent-directed Btrfs deduplication. It discovers matching fixed-size blocks, returns a reviewable JSON plan, and applies that plan only through an explicit CLI action or a separately enabled MCP tool.

This version does **not** have feature parity with upstream [bees](https://github.com/Zygo/bees). The original C++ sources and documentation remain in this repository; their daemon, extent scanner, persistent hash table, and operational guarantees do not describe the Rust binary. The original README is preserved in [docs/upstream-bees-README.md](docs/upstream-bees-README.md).

## Build

Current supported target: Linux x86_64 with Btrfs and kernel `openat2` support (Linux 5.6 or newer). Build with Rust 1.88 or newer:

```sh
cargo build --locked --release
./target/release/agentic-bees --help
```

The binary uses the kernel deduplication ioctl; it does not require the upstream bees executable. Start with ordinary user permissions. Reading source files and writing destination files must be permitted; a permission failure is a reason to review access, not to automatically rerun as root.

## Inspect, scan, review, apply

Replace `/srv/dedupe-data` with an existing Btrfs directory you are authorized to operate on. Keep all plans, state, lock files, and command output **outside the scanned tree**, including when that tree contains your home directory. The CLI rejects `--output`, `--resume`, and run state/lock paths inside the scanned tree and rejects symlink paths for those files. You must also keep shell-redirection output outside it.

```sh
# This example assumes /srv/dedupe-data does not contain this state directory.
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/agentic-bees"
mkdir -p "$state_dir"
agentic-bees inspect /srv/dedupe-data
agentic-bees scan /srv/dedupe-data \
  --max-files 1000 --max-bytes 67108864 --max-seconds 10 \
  --block-size 131072 --output "$state_dir/plan.json"
```

`scan` reads file data and prints the full plan as JSON even when `--output` saves it. Check `warnings`, `complete`, `stop_reason`, and the source/destination ranges in `candidates`. An incomplete plan can contain usable candidates. Preserve that plan before continuing if you want to apply its candidates: resumed scans retain a bounded hash index and cursor, but return a new batch of candidates rather than accumulating old batches.

```sh
agentic-bees scan /srv/dedupe-data \
  --max-files 1000 --max-bytes 67108864 --max-seconds 10 \
  --block-size 131072 --resume "$state_dir/plan.json" \
  --output "$state_dir/next-plan.json"

# Run only after explicit authorization to apply this reviewed plan.
agentic-bees apply "$state_dir/plan.json"
```

Apply rechecks file identity and content before asking the kernel to deduplicate. It can partially succeed; inspect every result and the `errors` count. Reported `bytes_deduped` are **kernel-processed logical bytes**, not measured physical disk savings.

## Finite repeated scans

`run` is an explicit finite loop, with a default of one cycle. It resumes through `--state`, uses a neighboring `.lock` file, and saves state after each scan. It never calls Jev.

```sh
agentic-bees run /srv/dedupe-data --state "$state_dir/run.json" \
  --cycles 3 --interval 60 \
  --max-files 1000 --max-bytes 67108864 --max-seconds 10
```

This command only discovers. Adding `--apply` explicitly authorizes application of each newly generated plan during those cycles; review the scope before using it. Do not combine `run` with `--resume` or `--after`.

## Optional advice and MCP

`agentic-bees decide PLAN.json` asks Jev for a next-step recommendation. Set `JEV_API_KEY` in the process environment; `JEV_MODEL` defaults to `jev-latest` and `JEV_BASE_URL` to `https://api.typesafe.ai/v1`. Only allowlisted counters and a completion flag leave the machine: paths, hashes, warning text, and file contents are excluded. This is an external API request and may incur provider charges. The result is always `advisory_only: true` and cannot authorize execution.

To use an existing local Magpie gateway with its `typesafe` provider and `jev-latest` model:

```sh
export JEV_BASE_URL='http://127.0.0.1:3425/v1'
export JEV_MODEL='typesafe/jev-latest'
export JEV_API_KEY='magpie'
```

`magpie` is a nonsecret placeholder accepted by the direct loopback gateway; Magpie manages the real provider credentials. `decide` uses the native `/v1/systemone` route and can still incur provider charges through the gateway. These variables alone send no requests; `inspect`, `scan`, `apply`, `run`, and MCP do not call Jev. See [the guide](docs/agentic-bees.md#using-a-local-magpie-gateway) for persistent shell configuration.

The stdio MCP server exposes `inspect`, `scan`, and `apply`:

```sh
agentic-bees mcp --root /srv/dedupe-data
```

The host must supply one or more existing absolute `--root` directories. Apply is disabled unless the host explicitly adds `--enable-apply`. Client roots and tool arguments cannot expand that scope or enable mutation. See [examples/mcp.json](examples/mcp.json) for a read-only host configuration and [the command and MCP guide](docs/agentic-bees.md) for exact tool arguments, limits, and resume behavior.

## Scope and limitations

- Discovery matches fixed block boundaries with BLAKE3; it is not an extent-aware whole-filesystem scanner. Hard links are not duplicate candidates, symlinks are not traversed by the engine, and traversal skips other devices.
- Hash index and candidate batches are bounded to 65,536 entries each. Index eviction can miss matches; completing traversal does not prove all duplicate data was discovered.
- Time and byte budgets bound cooperative discovery work, not kernel or filesystem latency. Very wide directories can fail the bounded scan and require a narrower root.
- Plans contain sensitive local paths, hashes, and metadata. Protect them locally even though optional Jev advice strips those fields.
- There is no background service, filesystem event monitoring, automatic scheduling, automatic model-driven execution, or upstream bees compatibility layer.

[Companion agent skill](skills/agentic-bees/SKILL.md) · [Local Arch packaging](docs/agentic-bees.md#local-arch-package) · [License](COPYING) (GPL-3.0-or-later)
