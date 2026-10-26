"""Drive an explicitly selected agentic-bees binary on isolated Btrfs test data.

Usage: python -I tests/btrfs_integration.py /absolute/path/to/agentic-bees /btrfs/temp-parent
No provider calls. No files outside the new temporary test directory are mutated.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary, parent = sys.argv[1:]

def cli(*args, success=True):
    process = subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=60)
    assert (process.returncode == 0) == success, (args, process.stdout, process.stderr)
    return json.loads(process.stdout)

with tempfile.TemporaryDirectory(prefix="agentic-bees-test-", dir=parent) as directory:
    base = Path(directory)
    root = base / "data"
    root.mkdir()
    payload = os.urandom(262144)
    for name, data in [("a", payload), ("b", os.urandom(4096) + payload), ("c", payload * 2)]:
        (root / name).write_bytes(data)
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()}
    plan = cli("scan", root)
    shifted = [c for c in plan["candidates"] if c["destination"]["path"] == str(root / "b")]
    assert sum(c["length"] for c in shifted) == len(payload)
    assert max(c["length"] for c in shifted) == 131072
    saved = base / "plan.json"
    saved.write_text(json.dumps(plan))
    assert cli("apply", saved)["errors"] == 0
    state = base / "state"
    result = cli("service", "start", root, "--state-dir", state, "--max-passes", 1,
                 "--max-bytes", 135168, "--batch-interval", 0, "--apply")
    assert result["phase"] == "stopped" and result["totals"]["passes_completed"] == 1
    assert not cli("service", "status", state)["active"]
    assert cli("service", "plan", state)["persistent_index_entries"] > 0
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()}
    assert before == after
    print("Btrfs shifted matching, apply, durable sector continuation, SQLite index and content checks passed")
