"""Leakage of bucketed search labels (static snapshot and query stream).

Labels follow search_tag_core (HMAC-SHA256 truncated to b bits); here they are generated with the same
construction in Python and cross-checked against tests/tag_vectors.json. Names: Faker en_US (first names:
top 200 per decade, 1960s-1990s, from the US Social Security Administration; surnames: top 1000 from US
Census data; weights derived from the counts, as stated in the Faker source) and it_IT (flat lists: no
frequencies available) -- see the README of this folder for the limits. Run: python3 experiments/bucket_leakage.py [--n 20000] [--seed 1]

Besides the label experiments, the script computes how many of the k x k combinations of the k most common
US first names and surnames are singled out by the pair of their prefixes (key "top_combinations").
"""
import argparse
import collections
import hashlib
import hmac
import json
import platform
import sys
import unicodedata
from pathlib import Path
from typing import Any

import faker
import numpy as np
from faker.providers.person import en_US, it_IT

# Length of the searchable prefix, in characters.
PREF = 3
# Label sizes in bits; None stands for the deterministic prefix ciphertext (label = prefix).
BITS = [2, 4, 6, 8, 10, 12, 16]
HERE = Path(__file__).resolve().parent.parent

# A population is (first names, first-name weights, surnames, surname weights); weights sum to 1.
Population = tuple[list[str], np.ndarray, list[str], np.ndarray]


def norm(t: str) -> str:
    """Search normalisation of normalizeSearch: NFKD, case folding, no accents, no spaces or _ - ' marks."""
    t = unicodedata.normalize("NFKD", t).upper().lower()
    t = "".join(c for c in t if not unicodedata.category(c).startswith("M"))
    t = unicodedata.normalize("NFC", t)
    return "".join(c for c in t if not (c.isspace() or c in "_-'’ʼ"))
# end def norm


def prefix(s: str, pref: int = PREF) -> str:
    """First `pref` characters of the normalised string."""
    return "".join(list(norm(s))[:pref])
# end def prefix


def tag(key: bytes, term: str, field: str, bits: int, pref: int = PREF) -> int:
    """Search label of `term` in `field`: the first `bits` bits of an HMAC of its normalised prefix."""
    kt = hmac.new(key, b"client-encdec tag v1", hashlib.sha256).digest()
    p = prefix(term, pref)
    m = hmac.new(kt, field.encode() + b"\x00" + p.encode(), hashlib.sha256).digest()
    return int.from_bytes(m[:4], "big") >> (32 - bits)
# end def tag


def check_against_vectors() -> None:
    """Assert that the Python labels equal the vectors produced by the Rust function search_tag_core."""
    with open(HERE / "tests" / "tag_vectors.json") as fp:
        vectors = json.load(fp)
    # end with
    for key, term, pl, field, bits, exp in vectors:
        got = format(tag(bytes.fromhex(key), term, field, bits, pl), "0%dx" % ((bits + 3) // 4))
        assert got == exp, (term, got, exp)
    # end for
# end def check_against_vectors


def population(name: str) -> Population:
    """Names and normalised weights of the population `name` ("en_US" or "it_IT")."""
    if name == "en_US":
        f = en_US.Provider.first_names
        l = en_US.Provider.last_names
        fn, fw = list(f), np.array(list(f.values()))
        ln, lw = list(l), np.array(list(l.values()))
    else:
        fn = sorted(set(it_IT.Provider.first_names))
        ln = sorted(set(it_IT.Provider.last_names))
        fw = np.ones(len(fn))
        lw = np.ones(len(ln))
    # end if
    return fn, fw / fw.sum(), ln, lw / lw.sum()
# end def population


def draw(rng: np.random.Generator, names: list[str], w: np.ndarray, n: int) -> list[str]:
    """n names drawn with replacement according to the weights w."""
    return [names[i] for i in rng.choice(len(names), size=n, p=w)]
# end def draw


def labels(prefixes: list[str], key: bytes, field: str, bits: int | None) -> dict[str, Any]:
    """Label per distinct prefix; None -> the prefix itself (deterministic ciphertext)."""
    return {p: (p if bits is None else tag(key, p, field, bits)) for p in set(prefixes)}
# end def labels


def rank_attack(true_pref: list[str], lab: dict[str, Any], aux_freq: collections.Counter) -> float:
    """Keyless frequency attack: k-th most frequent label -> k-th most frequent auxiliary prefix."""
    cnt = collections.Counter(lab[p] for p in true_pref)
    ordered_labels = [l for l, _ in cnt.most_common()]
    aux = [p for p, _ in sorted(aux_freq.items(), key=lambda kv: -kv[1])]
    guess = {l: aux[i] for i, l in enumerate(ordered_labels) if i < len(aux)}
    return sum(1 for p in true_pref if guess.get(lab[p]) == p) / len(true_pref)
# end def rank_attack


def oracle_bayes(true_pref: list[str], lab: dict[str, Any]) -> float:
    """Upper bound: the attacker knows label -> prefixes (can compute labels) and guesses the most frequent."""
    by = collections.defaultdict(collections.Counter)
    for p in true_pref:
        by[lab[p]][p] += 1
    # end for
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(true_pref)
# end def oracle_bayes


def static_block(rng: np.random.Generator, key: bytes, pop: Population, n: int) -> tuple[list[dict[str, Any]], list[str], collections.Counter]:
    """Static adversary: sizes of the buckets, precision, records singled out and rank attack on a stored copy."""
    fn, fw, ln, lw = pop
    first = draw(rng, fn, fw, n)
    last = draw(rng, ln, lw, n)
    pf = [prefix(x) for x in first]
    pl = [prefix(x) for x in last]
    aux_f = collections.Counter(prefix(x) for x in draw(rng, fn, fw, 10 * n))
    rows = []
    for bits in [None] + BITS:
        lf = labels(pf, key, "firstname", bits)
        ll = labels(pl, key, "surname", bits)
        tf = [lf[p] for p in pf]
        tl = [ll[p] for p in pl]
        size_f = collections.Counter(tf)
        pair = collections.Counter(zip(tf, tl))
        unique = sum(1 for k in zip(tf, tl) if pair[k] == 1) / n
        # False positives for a first-name query on a random record's prefix.
        qs = rng.choice(n, size=2000)
        cnt_pref = collections.Counter(pf)
        prec_f = float(np.mean([cnt_pref[pf[i]] / size_f[tf[i]] for i in qs]))  # true rows / rows returned
        mean_rows = float(np.mean([size_f[tf[i]] for i in qs]))
        # Same for name+surname queries (intersection of the two labels).
        mean_rows2 = float(np.mean([pair[(tf[i], tl[i])] for i in qs]))
        acc = rank_attack(pf, lf, aux_f)
        # Null control: break the link between records and labels (shuffle the true prefixes).
        perm = list(pf)
        rng.shuffle(perm)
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
    # end for
    return rows, pf, aux_f
# end def static_block


def dynamic_block(rng: np.random.Generator, key: bytes, pf: list[str], aux_f: collections.Counter, qs_list: list[int], reps: int = 20) -> list[dict[str, Any]]:
    """Dynamic adversary: it sees the stream of (label, rows returned); queries follow the prefix distribution."""
    n = len(pf)
    cnt_p = collections.Counter(pf)
    prefs = list(cnt_p)
    w = np.array([cnt_p[p] for p in prefs], float)
    w /= w.sum()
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
                for l, _ in qc.most_common():  # most queried label first
                    cand = [p for p in aux_order if p not in used and cnt_p[p] <= size[l]]
                    if cand:  # rows returned >= rows of the prefix
                        guess[l] = cand[0]
                        used.add(cand[0])
                    # end if
                # end for
                accs.append(sum(1 for l, p in zip(ql, qp) if guess.get(l) == p) / q)
                sh = list(qp)
                rng.shuffle(sh)  # null: queries unrelated to labels
                nulls.append(sum(1 for l, p in zip(ql, sh) if guess.get(l) == p) / q)
            # end for
            out.append(dict(bits=bits, queries=q, acc=float(np.mean(accs)), acc_sd=float(np.std(accs)),
                            null=float(np.mean(nulls))))
        # end for
    # end for
    return out
# end def dynamic_block


def top_combinations(pop: Population, k: int = 100, pref: int = PREF) -> dict[str, Any]:
    """Prefix pairs of the k x k combinations of the k most common first names and surnames.

    No random numbers are used: the k names with the largest weights are taken in the order of the Faker
    lists (stable sort). A combination is "singled out" if no other combination has the same pair of prefixes.
    """
    fn, fw, ln, lw = pop
    top_f = [fn[i] for i in np.argsort(-fw, kind="stable")[:k]]
    top_l = [ln[i] for i in np.argsort(-lw, kind="stable")[:k]]
    pairs = collections.Counter((prefix(f, pref), prefix(l, pref)) for f in top_f for l in top_l)
    singled_out = sum(1 for c in pairs.values() if c == 1)
    total = k * k
    assert sum(pairs.values()) == total
    return dict(k=k, combinations=total, distinct_pairs=len(pairs), singled_out=singled_out,
                share_singled_out=singled_out / total, pref=pref)
# end def top_combinations


def main() -> None:
    """Run the static and dynamic experiments on both populations and write results.json."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="experiments/results.json")
    a = ap.parse_args()
    check_against_vectors()
    key = hashlib.sha256(b"experiment key").digest()
    res = dict(params=dict(n=a.n, seed=a.seed, pref=PREF, bits=BITS, python=sys.version.split()[0],
                           numpy=np.__version__, faker=faker.VERSION, platform=platform.platform()),
               static={}, dynamic={}, top_combinations={})
    for name in ("en_US", "it_IT"):
        rng = np.random.default_rng(a.seed)
        pop = population(name)
        rows, pf, aux = static_block(rng, key, pop, a.n)
        res["static"][name] = rows
        res["dynamic"][name] = dynamic_block(rng, key, pf, aux, [100, 1000, 10000])
        # Only en_US has frequencies, so only there "most common" is defined.
        if name == "en_US":
            res["top_combinations"][name] = top_combinations(pop)
            # Positive control: with whole names (the k names are distinct) every combination is singled out.
            full = top_combinations(pop, pref=100)
            assert full["share_singled_out"] == 1.0, full
            # Monotonicity control: a 1-character prefix singles out fewer combinations than a 3-character one.
            assert top_combinations(pop, pref=1)["share_singled_out"] < res["top_combinations"][name]["share_singled_out"]
        # end if
        print(name, "done", flush=True)
    # end for
    with open(a.out, "w") as fp:
        json.dump(res, fp, indent=1)
    # end with
# end def main


if __name__ == "__main__":
    main()
# end if
