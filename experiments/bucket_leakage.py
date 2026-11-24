"""Leakage of bucketed search labels (static snapshot and query stream).

Labels follow search_tag_core (HMAC-SHA256 truncated to b bits); here they are generated with the same
construction in Python and cross-checked against tests/tag_vectors.json. Names: Faker en_US (frequencies
from the US Census, weighted) and it_IT (flat lists: no frequencies available) -- see the README of this
folder for the limits. Run: python3 experiments/bucket_leakage.py [--n 20000] [--seed 1]
"""
import argparse, collections, hashlib, hmac, json, math, platform, sys, unicodedata
from pathlib import Path
import numpy as np
import faker
from faker.providers.person import en_US, it_IT

PREF = 3
BITS = [2, 4, 6, 8, 10, 12, 16]          # None = deterministic prefix ciphertext (label = prefix)
HERE = Path(__file__).resolve().parent.parent

def norm(t):
    t = unicodedata.normalize("NFKD", t).upper().lower()
    t = "".join(c for c in t if not unicodedata.category(c).startswith("M"))
    t = unicodedata.normalize("NFC", t)
    return "".join(c for c in t if not (c.isspace() or c in "_-'’ʼ"))

def tag(key, term, field, bits):
    kt = hmac.new(key, b"client-encdec tag v1", hashlib.sha256).digest()
    p = "".join(list(norm(term))[:PREF])
    m = hmac.new(kt, field.encode() + b"\x00" + p.encode(), hashlib.sha256).digest()
    return int.from_bytes(m[:4], "big") >> (32 - bits)

def check_against_vectors():
    for key, term, pl, field, bits, exp in json.load(open(HERE / "tests" / "tag_vectors.json")):
        global PREF
        old, PREF = PREF, pl
        got = format(tag(bytes.fromhex(key), term, field, bits), "0%dx" % ((bits + 3) // 4))
        PREF = old
        assert got == exp, (term, got, exp)

def population(name, rng):
    if name == "en_US":
        f = en_US.Provider.first_names; l = en_US.Provider.last_names
        fn, fw = list(f), np.array(list(f.values())); ln, lw = list(l), np.array(list(l.values()))
    else:
        fn = sorted(set(it_IT.Provider.first_names)); ln = sorted(set(it_IT.Provider.last_names))
        fw = np.ones(len(fn)); lw = np.ones(len(ln))
    return fn, fw / fw.sum(), ln, lw / lw.sum()

def draw(rng, names, w, n): return [names[i] for i in rng.choice(len(names), size=n, p=w)]

def prefix(s): return "".join(list(norm(s))[:PREF])

def labels(prefixes, key, field, bits):
    """label per distinct prefix; None -> the prefix itself (deterministic ciphertext)."""
    return {p: (p if bits is None else tag(key, p, field, bits)) for p in set(prefixes)}

def rank_attack(true_pref, lab, aux_freq):
    """keyless frequency attack: k-th most frequent label -> k-th most frequent auxiliary prefix."""
    cnt = collections.Counter(lab[p] for p in true_pref)
    ordered_labels = [l for l, _ in cnt.most_common()]
    aux = [p for p, _ in sorted(aux_freq.items(), key=lambda kv: -kv[1])]
    guess = {l: aux[i] for i, l in enumerate(ordered_labels) if i < len(aux)}
    return sum(1 for p in true_pref if guess.get(lab[p]) == p) / len(true_pref)

def oracle_bayes(true_pref, lab):
    """upper bound: attacker knows label -> prefixes (can compute labels) and guesses the most frequent."""
    by = collections.defaultdict(collections.Counter)
    for p in true_pref: by[lab[p]][p] += 1
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(true_pref)

def static_block(rng, key, pop, n):
    fn, fw, ln, lw = pop
    first = draw(rng, fn, fw, n); last = draw(rng, ln, lw, n)
    pf = [prefix(x) for x in first]; pl = [prefix(x) for x in last]
    aux_f = collections.Counter(prefix(x) for x in draw(rng, fn, fw, 10 * n))
    rows = []
    for bits in [None] + BITS:
        lf = labels(pf, key, "firstname", bits); ll = labels(pl, key, "surname", bits)
        tf = [lf[p] for p in pf]; tl = [ll[p] for p in pl]
        size_f = collections.Counter(tf)
        pair = collections.Counter(zip(tf, tl))
        unique = sum(1 for k in zip(tf, tl) if pair[k] == 1) / n
        # false positives for a first-name query on a random record's prefix
        qs = rng.choice(n, size=2000)
        cnt_pref = collections.Counter(pf)
        prec_f = float(np.mean([cnt_pref[pf[i]] / size_f[tf[i]] for i in qs]))  # true rows / rows returned
        mean_rows = float(np.mean([size_f[tf[i]] for i in qs]))
        # same for name+surname queries (intersection of the two labels)
        mean_rows2 = float(np.mean([pair[(tf[i], tl[i])] for i in qs]))
        acc = rank_attack(pf, lf, aux_f)
        # null control: break the link between records and labels (shuffle the true prefixes)
        perm = list(pf); rng.shuffle(perm)
        cnt = collections.Counter(lf[p] for p in pf)
        order = [l for l, _ in cnt.most_common()]
        auxo = [p for p, _ in sorted(aux_f.items(), key=lambda kv: -kv[1])]
        g = {l: auxo[i] for i, l in enumerate(order) if i < len(auxo)}
        acc_null = sum(1 for t, p in zip(tf, perm) if g.get(t) == p) / n
        rows.append(dict(bits=bits, buckets=len(size_f), max_bucket=max(size_f.values()),
                         mean_rows_one_field=mean_rows, mean_rows_two_fields=mean_rows2,
                         precision_one_field=prec_f, unique_pair=unique,
                         rank_attack=acc, rank_attack_null=acc_null,
                         oracle_bound=oracle_bayes(pf, lf), distinct_prefixes=len(set(pf))))
    return rows, pf, aux_f

def dynamic_block(rng, key, pf, aux_f, qs_list, reps=20):
    """attacker sees the stream of (label, rows returned); queries follow the prefix distribution."""
    n = len(pf); cnt_p = collections.Counter(pf)
    prefs = list(cnt_p); w = np.array([cnt_p[p] for p in prefs], float); w /= w.sum()
    aux_order = [p for p, _ in sorted(aux_f.items(), key=lambda kv: -kv[1])]
    out = []
    for bits in [None] + BITS:
        lab = labels(pf, key, "firstname", bits)
        size = collections.Counter(lab[p] for p in pf)
        for q in qs_list:
            accs, nulls = [], []
            for _ in range(reps):
                qp = [prefs[i] for i in rng.choice(len(prefs), size=q, p=w)]
                ql = [lab[p] for p in qp]
                qc = collections.Counter(ql)
                used, guess = set(), {}
                for l, _ in qc.most_common():              # most queried label first
                    cand = [p for p in aux_order if p not in used and cnt_p[p] <= size[l]]
                    if cand:                               # rows returned >= rows of the prefix
                        guess[l] = cand[0]; used.add(cand[0])
                accs.append(sum(1 for l, p in zip(ql, qp) if guess.get(l) == p) / q)
                sh = list(qp); rng.shuffle(sh)             # null: queries unrelated to labels
                nulls.append(sum(1 for l, p in zip(ql, sh) if guess.get(l) == p) / q)
            out.append(dict(bits=bits, queries=q, acc=float(np.mean(accs)), acc_sd=float(np.std(accs)),
                            null=float(np.mean(nulls))))
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--out", default="experiments/results.json")
    a = ap.parse_args()
    check_against_vectors()
    key = hashlib.sha256(b"experiment key").digest()
    res = dict(params=dict(n=a.n, seed=a.seed, pref=PREF, bits=BITS, python=sys.version.split()[0],
                           numpy=np.__version__, faker=faker.VERSION, platform=platform.platform()),
               static={}, dynamic={})
    for name in ("en_US", "it_IT"):
        rng = np.random.default_rng(a.seed)
        rows, pf, aux = static_block(rng, key, population(name, rng), a.n)
        res["static"][name] = rows
        res["dynamic"][name] = dynamic_block(rng, key, pf, aux, [100, 1000, 10000])
        print(name, "done", flush=True)
    json.dump(res, open(a.out, "w"), indent=1)
