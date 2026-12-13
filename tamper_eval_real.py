import oqs, hashlib, json, random, math, csv, sys
sys.path.insert(0, ".")
from cvaf_ingest import iter_dataset

ALG = "ML-DSA-65"
M = 1000
N_TRIALS = 1000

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
        out.append(x[0] if isinstance(x, tuple) else x)
        if len(out) >= n:
            break
    return out

def seal(entries, seq, signer):
    leaves = [sha3(e) for e in entries]
    root = merkle_root(leaves)
    msg = root + seq.to_bytes(8, "big") + (0).to_bytes(8, "big")
    sig = signer.sign(msg)
    return {"entries": entries, "root": root, "msg": msg, "sig": sig}

def verify(sealed, pk):
    leaves = [sha3(e) for e in sealed["entries"]]
    if merkle_root(leaves) != sealed["root"]:
        return False
    v = oqs.Signature(ALG)
    try:
        return v.verify(sealed["msg"], sealed["sig"], pk)
    except Exception:
        return False

def wilson(p, n, z=1.96):
    denom = 1 + z*z/n
    centre = (p + z*z/(2*n)) / denom
    half = z * math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / denom
    return centre - half, centre + half

signer = oqs.Signature(ALG)
pk = signer.generate_keypair()
stream = iter_dataset()
results = []

for attack in ["payload_modified", "entry_deleted", "entry_reordered",
               "timestamp_modified", "signature_forged"]:
    detected = 0
    for trial in range(N_TRIALS):
        batch = take(stream, M)
        if len(batch) < M:
            stream = iter_dataset()
            batch = take(stream, M)
        sealed = seal(batch, trial, signer)

        if attack == "payload_modified":
            i = random.randrange(M)
            rec = json.loads(sealed["entries"][i].decode())
            rec["payload"] = rec["payload"] + "X"
            sealed["entries"][i] = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        elif attack == "entry_deleted":
            sealed["entries"].pop(random.randrange(M))
        elif attack == "entry_reordered":
            i, j = random.sample(range(M), 2)
            sealed["entries"][i], sealed["entries"][j] = sealed["entries"][j], sealed["entries"][i]
        elif attack == "timestamp_modified":
            i = random.randrange(M)
            rec = json.loads(sealed["entries"][i].decode())
            rec["ts"] = str(float(rec["ts"]) + 1.0)
            sealed["entries"][i] = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        elif attack == "signature_forged":
            sealed["sig"] = bytes(len(sealed["sig"]))

        if not verify(sealed, pk):
            detected += 1

    p = detected / N_TRIALS
    lo, hi = wilson(p, N_TRIALS)
    results.append({"attack": attack, "trials": N_TRIALS, "detected": detected,
                    "detection_rate": f"{p*100:.3f}%",
                    "ci95_low": f"{lo*100:.3f}%", "ci95_high": f"{hi*100:.3f}%"})
    print(f"{attack:20s} trials={N_TRIALS} detected={detected} rate={p*100:.3f}% CI95=[{lo*100:.3f}%, {hi*100:.3f}%]")

with open("table4_real_tamper.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=results[0].keys()); w.writeheader(); w.writerows(results)
print("Wrote table4_real_tamper.csv")
