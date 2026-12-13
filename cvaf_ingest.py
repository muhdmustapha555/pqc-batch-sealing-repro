"""
CVAF-DS v2.0 ingestion adapter.

Parses standard/enriched auditd lines from data/<os>/<run>/raw_audit/audit.log*
into 5WH records and yields deterministic canonical byte strings for the
sealing pipeline. Streaming; no full-file load.
"""
import os, re, json, sys
from pathlib import Path

ROOT = Path(os.environ.get("CVAF_ROOT", "cvaf_ds/CVAF-DS-v2"))

# auditd line: type=TYPE msg=audit(<ts>:<serial>): k=v k=v ...
LINE_RE = re.compile(r"^type=(\S+)\s+msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")

# key=value where value is either "quoted" or a bare token.
# Groups: (1) key, (2) whole value (with or without quotes), (3) inside-of-quotes or None.
KV_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')

def parse_line(line):
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    etype, ts, serial, rest = m.groups()
    kv = {}
    for key, whole, _inner in KV_RE.findall(rest):
        val = whole
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        kv[key] = val
    return etype, ts, serial, kv

def to_5wh(etype, ts, serial, kv, tenant):
    who = kv.get("auid") or kv.get("uid") or "unset"
    if who == "4294967295":
        who = "unset"
    when = ts
    what = etype if "syscall" not in kv else f"{etype}:syscall={kv['syscall']}"
    where = kv.get("comm") or kv.get("exe") or kv.get("hostname") or tenant
    why = kv.get("key", "")
    how = json.dumps({k: kv[k] for k in sorted(kv)}, separators=(",", ":"), ensure_ascii=False)
    rec = {
        "tenant": tenant,
        "actor": who,
        "event": what,
        "ts": when,
        "loc": where,
        "why": why,
        "payload": how,
        "serial": serial,
    }
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def iter_run(run_dir):
    tenant = f"{run_dir.parent.name}_{run_dir.name}"
    for logf in sorted((run_dir / "raw_audit").glob("audit.log*")):
        with logf.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parsed = parse_line(line)
                if parsed is None:
                    continue
                etype, ts, serial, kv = parsed
                yield to_5wh(etype, ts, serial, kv, tenant), tenant

def iter_dataset(root=None):
    root = root or ROOT
    for os_dir in sorted((root / "data").glob("*")):
        if not os_dir.is_dir():
            continue
        for run_dir in sorted(os_dir.glob("*_day1")):
            yield from iter_run(run_dir)

if __name__ == "__main__":
    n = 0
    for canon, tenant in iter_dataset():
        if n < 3:
            sys.stdout.write(f"{tenant} :: {canon[:180]!r}\n")
        n += 1
        if n >= 20:
            break
    print(f"sampled {n} records")
