"""
Sealing pipeline on real CVAF-DS v2 auditd events.
Batches real canonical records at m in {100, 500, 1000, 5000}, 30 batches each.
"""
import oqs, time, csv, statistics, hashlib, sys
sys.path.insert(0, ".")
from cvaf_ingest import iter_dataset

ALG = "ML-DSA-65"
BATCH_SIZES = [100, 500, 1000, 5000]
N_BATCHES   = 30
OUT         = "table2_real_pipeline.csv"

def sha3(b): return hashlib.sha3_256(b).digest()

def merkle_root(leaves):
    if len(leaves) == 1:
        return sha3(b"\x00" + leaves[0])
    level = [sha3(b"\x00" + l) for l in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i+1] if i+1 < len(level) else level[i]
            nxt.append(sha3(b"\x01" + a + b))
        level = nxt
    return level[0]

def take(gen, n):
    out = []
    for x in gen:
        out.append(x)
        if len(out) >= n:
            break
    return out

rows = []
signer = oqs.Signature(ALG)
pk = signer.generate_keypair()

# Fresh stream per batch-size setting; sampling the first N records of each run
# would not be representative, so we continue the dataset stream across batches.
stream = iter_dataset()

for m in BATCH_SIZES:
    canon_t, merkle_t, sign_t, total_t, entry_sizes = [], [], [], [], []
    for b in range(N_BATCHES):
        batch = take(stream, m)
        if len(batch) < m:
            # restart the stream and pad
            stream = iter_dataset()
            batch = take(stream, m)
        entries = [c for c, _ in batch]
        entry_sizes.extend(len(e) for e in entries)
        t0 = time.perf_counter_ns()
        leaves = [sha3(e) for e in entries]
        root = merkle_root(leaves)
        t1 = time.perf_counter_ns()
        msg = root + b.to_bytes(8, "big") + int(time.time_ns()).to_bytes(8, "big")
        sig = signer.sign(msg)
        t2 = time.perf_counter_ns()
        assert signer.verify(msg, sig, pk)
        t3 = time.perf_counter_ns()

        # We report: (canonicalisation not separately timed here, since the
        # adapter streams pre-canonical bytes) -> hashing/Merkle, signing, verify.
        canon_t.append(0.0)
        merkle_t.append((t1-t0)/1e6)
        sign_t.append((t2-t1)/1e6)
        total_t.append((t3-t0)/1e6)

    rows.append({
        "m": m,
        "n_batches": N_BATCHES,
        "mean_entry_bytes": round(statistics.mean(entry_sizes), 2),
        "merkle_med_ms": round(statistics.median(merkle_t), 4),
        "sign_med_ms": round(statistics.median(sign_t), 4),
        "total_med_ms": round(statistics.median(total_t), 4),
        "per_entry_us": round(statistics.median(total_t)/m*1000, 4),
    })
    r = rows[-1]
    print(f"m={m:5d}  entryB={r['mean_entry_bytes']:7.2f}  "
          f"merkle={r['merkle_med_ms']:8.4f} ms  sign={r['sign_med_ms']:8.4f} ms  "
          f"total={r['total_med_ms']:8.4f} ms  per_entry={r['per_entry_us']:7.3f} us")

with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
print("Wrote", OUT)
