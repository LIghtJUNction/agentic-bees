---
name: agentic-bees
description: Use an AI agent to plan and perform bounded, on-demand Btrfs duplicate scans and authorized deduplication with agentic-bees; no resident daemon or external AI API required.
---

# Bounded Btrfs deduplication

Use this skill when the user wants duplicate discovery or explicitly authorized deduplication with `agentic-bees`. Check the actual binary's help: installed v0.1.0 lacks newer development features. Current development supports sector anchors, SQLite hints, a resumable foreground service and optional extent discovery, but full upstream bees parity remains unfinished. Supported target is Linux x86_64 with Btrfs and `openat2`.

## Establish scope

1. Find the installed binary or the repository's `target/release/agentic-bees`; check `--version`/`--help`. Do not install software or services unless requested.
2. Determine the exact existing absolute directory the user authorized. Use the narrowest useful root. Do not substitute `/`, the entire home directory, or a broader mount merely because it is accessible.
3. Choose plan/output/state storage outside the scanned tree, including its resolved location and any neighboring `.lock` file. Create the parent directory if needed. Do not put a changing plan inside the data being scanned. Plans contain paths, hashes, and metadata; retain them as local private data.
4. Run `agentic-bees inspect ROOT`. Confirm Btrfs before scanning. Use current user permissions; never prepend unconditional `sudo` or turn permission errors into authority to escalate.

## Agent-directed, on-demand workflow

The current assistant is the decision-maker: inspect filesystem capacity, the requested scope and workload, then choose bounded scan budgets and useful subdirectories. Review results after each batch, adapt or stop on errors, competing workload, low value or user limits. Do not pretend the binary runs an autonomous model. Do not launch a daemon or install a timer. An external model API is unnecessary; do not send data to one unless explicitly requested.

Start with one bounded scan; adjust the budgets to the authorized task:

```sh
agentic-bees scan /authorized/btrfs-root \
  --max-files 1000 --max-bytes 67108864 --max-seconds 10 \
  --block-size 131072 --output /outside-scanned-tree/batch-1.json
```

Replace both paths before execution. Check `warnings`, `complete`, `stop_reason`, candidate count, logical candidate bytes, and each source/destination range. Sector shifts are supported, but alignment, budgets and index eviction can miss duplicates; successful traversal does not establish that all duplicates were found. Report errors or stale files plainly.

For continuation, preserve the full Plan and use the same root/block size:

```sh
agentic-bees scan /authorized/btrfs-root \
  --max-files 1000 --max-bytes 67108864 --max-seconds 10 \
  --block-size 131072 --resume /outside-scanned-tree/batch-1.json \
  --output /outside-scanned-tree/batch-2.json
```

A resumed batch retains the hash index and cursor but does not accumulate the previous batch's candidates. Preserve any batch needed for later review/application. `--after` alone does not preserve the index or partial-file progress. Each scan process exits; bounded hash entries live in the saved private plan between batches, not a resident database. Optional `--index` stores more hints on disk, not persistently in memory; it can grow, so monitor disk usage. Remove task-only plans, locks and temporary indices after completion, once no longer needed for recovery or audit. Report incomplete coverage if stopping before the pass completes.

## Apply only within authorization

Discovery, an agent recommendation, filesystem write permissions, and a model's `apply_plan` response do not authorize mutation. When the user has explicitly authorized applying this plan or a clearly defined finite scope, proceed within that authorization; do not ask for the same authorization again. Otherwise present the concrete plan and obtain that decision before applying.

```sh
agentic-bees apply /outside-scanned-tree/reviewed-plan.json
```

Apply validates identity, bounds, and content before kernel deduplication. It can partially succeed and has no transactional rollback. Inspect `errors` and every range status, including `differs`; rescan stale plans instead of weakening validation. Report `bytes_deduped` as kernel-processed **logical bytes**, never as physical disk space reclaimed. A separate filesystem measurement is needed for physical savings.

## Finite repetition and optional advice

Use `run` only when repeated scanning is part of the user's task. Set finite `--cycles`, explicit budgets, and an outside-tree `--state`. Default operation only discovers. `--apply` authorizes automatic application of each batch within those cycles and requires authorization for that scope. Do not add it to a discovery request. Run does not accept `--resume`/`--after`, call Jev, or create a background service.

Use `decide PLAN` only when external advice is wanted and Jev credentials are already provisioned. It calls a potentially billable provider with allowlisted aggregate counters and completion status; paths, hashes, warnings, and contents are excluded. Do not print or copy `JEV_API_KEY` into command arguments, logs, or configuration. Treat all returned choices as `advisory_only: true`; never use them as permission to apply.

## Durable service and extent discovery

When authorized work needs more than a bounded batch, use `service start ROOT --state-dir /outside/private-state --max-passes 1` with explicit scan budgets. Its default limit is one batch. Add `--apply` only for a scope already authorized for mutation. `--continuous` explicitly opts into indefinite operation; never add it to a finite task. The service runs in the foreground and installs no startup unit.

The service's private state and SQLite index must be outside the root. Inspect `service status`, `service plan`, `last_error`, pending work and skipped counts. Pause/resume/stop enqueue control requests; status confirms their IDs after acknowledgement. Stop and signals finish the current batch. A failed checkpoint requires inspection and a fresh state directory for a rescan, rather than editing away the failure. Average byte pacing does not bound apply I/O or blocked calls.

`--extent-scan` is optional and requires an explicitly authorized complete subvolume root plus kernel tree-search privilege. Do not widen a narrower authorized directory to satisfy this restriction. It uses allocation/backref discovery, rechecks mapping and identity, and processes only that subvolume's references. Outside snapshots and unsupported references are counted and skipped. Residual-reference rewriting/allocation reclamation parity is unfinished. Permission errors do not grant escalation. Read-only `allocations`/`extents` expose bounded metadata; returned filesystem addresses are not physical device offsets.

## MCP recipe

The host launches `agentic-bees mcp --root /authorized/btrfs-root`. Its existing absolute roots are the authority boundary; client roots cannot extend them. Without host `--enable-apply`, `apply` is listed but denied. `allocations` and scan's `extent_scan: true` additionally require host `--enable-inventory` because discovery sees filesystem-wide allocation metadata. `extents` reads one authorized file's mappings. Do not edit host configuration to expand access or enable mutation without authorization.

- `inspect` arguments: `{"path":"/authorized/btrfs-root"}`.
- `scan` arguments have flattened `root`, `max_files`, `max_bytes`, `max_seconds`, `block_size`, `after`, and optional `resume`. Send numeric budgets explicitly, `after: null`, and either `resume: null` or the complete previous Plan object. Do not wrap options in an `options` property.
- Read scan's `structuredContent` or decode its JSON text as the full Plan. Preserve all metadata/index/resume fields.
- `apply` arguments: one `plan` property containing the full reviewed Plan object, never a pathname or JSON string. The host gate and user authorization still apply. Check structured `errors` even when the MCP tool invocation succeeds.

The CLI-only `decide` command is not an MCP tool. See the repository's `docs/agentic-bees.md` or installed `/usr/share/doc/agentic-bees/agentic-bees.md` for limits and examples.
