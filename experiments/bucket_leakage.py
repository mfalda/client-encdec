"""Leakage-abuse evaluation of bucketed search labels (v3 HKDF + canonical HMAC).

Addresses the methodological limitations of compact synthetic name lists by evaluating:
  1. Heavy-tailed clinical registry population (`heavy_tail`) with hand-set Zipf-Mandelbrot
     prefix distributions (not fitted to census data; see fit_prefix_zm.py for a comparison
     with US Census 2010 surnames and 2020 first names):
       - 1,400 distinct 3-char first-name prefixes partitioned by plaintext `sex` (M/F; 680 male,
         680 female, 40 unisex)
       - 4,500 distinct 3-char surname prefixes (heavy-tailed)
       - N = 20,000 patients (plus a sensitivity run at N = 100,000 with 5 seeds); prefix length
         fixed at 3
       - Multi-seed evaluation (default 20 independent seeds), reporting mean +/- SD.
  2. Compact reference population (`compact_366`, 366 distinct prefixes) matching the original
     Faker en_US vocabulary size so the bucket-saturation artifact at b >= 10 is explicitly shown.

Leakage-abuse attacks evaluated:
  - Snapshot univariate frequency attack (adversary ii-a, 1-field bucket ranking)
  - Query-stream frequency + volume attack (adversary ii-b, Q = 1,000 queries)
  - Auxiliary-conditioned snapshot attack exploiting plaintext `sex` column (M/F)
  - Joint 2-field unique-pair linkability (the joint (firstname, surname) frequency attack is
    not implemented)
  - Formal Bayes-optimal Oracle bound
  - Shuffled null control

Run: python experiments/bucket_leakage.py [--n 20000] [--seeds 20] [--population synthetic|census] [--out PATH]
Options must be spelled in full (abbreviations such as --seed are rejected).
"""
import argparse
import collections
import hashlib
import hmac
import json
import platform
import struct
import sys
import unicodedata
from pathlib import Path
from typing import Any

import numpy as np

PREF = 3
BITS = [2, 4, 6, 8, 10, 12, 16]
HERE = Path(__file__).resolve().parent.parent


def norm(t: str) -> str:
    """Search normalisation matching normalize_search_core in src/lib.rs."""
    t = unicodedata.normalize("NFKD", t).upper().lower()
    t = "".join(c for c in t if not unicodedata.category(c).startswith("M"))
    t = unicodedata.normalize("NFC", t)
    return "".join(c for c in t if not (c.isspace() or c in "_-'\u2019\u02bc"))
# end def norm


def encode_aad(parts: list[bytes]) -> bytes:
    """Canonical length-prefixed encoding matching encode_aad in src/lib.rs."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)
# end def encode_aad


def tag_v3(key: bytes, prefix_str: str, field: str, bits: int) -> int:
    """v3 search label: top `bits` bits of HMAC-SHA256(K_tag, encode_aad('v3','tag',field,prefix))."""
    k_tag = hmac.new(key, b"client-encdec v3 tag\x01", hashlib.sha256).digest()
    msg = encode_aad([b"v3", b"tag", field.encode(), prefix_str.encode()])
    m = hmac.new(k_tag, msg, hashlib.sha256).digest()
    return int.from_bytes(m[:4], "big") >> (32 - bits)
# end def tag_v3


def check_against_vectors() -> None:
    """Cross-check Python v3 tag implementation against Rust/JS reference vectors."""
    with open(HERE / "tests" / "tag_vectors.json", encoding="utf-8") as fp:
        vectors = json.load(fp)
    # end with
    for key_hex, term, pl, field, bits, exp in vectors:
        p = norm(term)[:pl]
        got = format(tag_v3(bytes.fromhex(key_hex), p, field, bits), f"0{(bits + 3) // 4}x")
        assert got == exp, (term, got, exp)
    # end for
# end def check_against_vectors


def zipf_mandelbrot(vocab_size: int, s: float, q: float) -> np.ndarray:
    """Normalised Zipf-Mandelbrot rank-frequency distribution p_k proportional to (k + q)^(-s)."""
    ranks = np.arange(1, vocab_size + 1, dtype=np.float64)
    w = (ranks + q) ** (-s)
    return w / w.sum()
# end def zipf_mandelbrot


def build_population(kind: str) -> dict[str, Any]:
    """Build synthetic prefix vocabularies and empirical Zipf-Mandelbrot weights.

    `heavy_tail` models a realistic clinical registry (ISTAT / US Census scale):
      - 700 male + 700 female first-name 3-char prefixes (with 3% unisex overlap)
      - 4,500 surname 3-char prefixes (heavy-tailed)
    `compact_366` models the small Faker en_US 366-prefix vocabulary for direct comparison.
    `census` uses the empirical 3-char prefix frequencies of US Census 2010 surnames and 2020 first names
    by sex (experiments/census_prefix_counts.json, written by fit_prefix_zm.py): no parametric model;
    prefixes shared by both sexes are the same string, so "unisex" overlap is whatever the data show.
    """
    if kind == "census":
        with open(HERE / "experiments" / "census_prefix_counts.json", encoding="utf-8") as fp:
            cc = json.load(fp)
        # end with
        out: dict[str, Any] = dict(kind=kind)
        for key, name in (("male", "male"), ("female", "female"), ("surname", "ln")):
            items = sorted(cc[key].items(), key=lambda kv: (-kv[1], kv[0]))
            w = np.array([c for _, c in items], dtype=np.float64)
            out[f"{name}_vocab"] = [k for k, _ in items]
            out[f"{name}_w"] = w / w.sum()
            assert len(w) > 100 and abs(out[f"{name}_w"].sum() - 1.0) < 1e-12 and (w > 0).all()
        # end for
        return out
    # end if
    if kind == "heavy_tail":
        v_m, v_f, v_u = 680, 680, 40
        v_last = 4500
        # Prefix strings: distinct deterministic codes
        fn_m = [f"m{i:04d}" for i in range(v_m)]
        fn_f = [f"f{i:04d}" for i in range(v_f)]
        fn_u = [f"u{i:04d}" for i in range(v_u)]
        # Weights conditioned on sex (M or F)
        wm_raw = zipf_mandelbrot(v_m + v_u, s=1.22, q=4.5)
        wf_raw = zipf_mandelbrot(v_f + v_u, s=1.22, q=4.5)
        male_vocab = fn_m + fn_u
        female_vocab = fn_f + fn_u
        ln_vocab = [f"s{i:05d}" for i in range(v_last)]
        wl = zipf_mandelbrot(v_last, s=1.08, q=8.0)
        return dict(
            kind=kind,
            male_vocab=male_vocab,
            male_w=wm_raw,
            female_vocab=female_vocab,
            female_w=wf_raw,
            ln_vocab=ln_vocab,
            ln_w=wl,
        )
    else:
        # Compact 366-prefix reference matching the original Faker en_US prefix cardinality
        v_m, v_f = 183, 183
        v_last = 510
        male_vocab = [f"cm{i:03d}" for i in range(v_m)]
        female_vocab = [f"cf{i:03d}" for i in range(v_f)]
        wm_raw = zipf_mandelbrot(v_m, s=1.18, q=3.0)
        wf_raw = zipf_mandelbrot(v_f, s=1.18, q=3.0)
        ln_vocab = [f"cs{i:04d}" for i in range(v_last)]
        wl = zipf_mandelbrot(v_last, s=1.02, q=5.0)
        return dict(
            kind=kind,
            male_vocab=male_vocab,
            male_w=wm_raw,
            female_vocab=female_vocab,
            female_w=wf_raw,
            ln_vocab=ln_vocab,
            ln_w=wl,
        )
    # end if
# end def build_population


def sample_records(rng: np.random.Generator, pop: dict[str, Any], n: int) -> tuple[list[str], list[str], list[str]]:
    """Sample n patients with correlated (sex, firstname_prefix, surname_prefix)."""
    sexes = rng.choice(["M", "F"], size=n, p=[0.49, 0.51]).tolist()
    m_count = sum(1 for s in sexes if s == "M")
    f_count = n - m_count
    m_draws = [pop["male_vocab"][i] for i in rng.choice(len(pop["male_vocab"]), size=m_count, p=pop["male_w"])]
    f_draws = [pop["female_vocab"][i] for i in rng.choice(len(pop["female_vocab"]), size=f_count, p=pop["female_w"])]
    im, if_ = 0, 0
    pf = []
    for s in sexes:
        if s == "M":
            pf.append(m_draws[im])
            im += 1
        else:
            pf.append(f_draws[if_])
            if_ += 1
        # end if
    # end for
    pl = [pop["ln_vocab"][i] for i in rng.choice(len(pop["ln_vocab"]), size=n, p=pop["ln_w"])]
    return sexes, pf, pl
# end def sample_records


def compute_labels(prefixes: list[str], key: bytes, field: str, bits: int | None) -> dict[str, Any]:
    """Map each distinct prefix to its bucket label (or itself for deterministic mode)."""
    return {p: (p if bits is None else tag_v3(key, p, field, bits)) for p in set(prefixes)}
# end def compute_labels


def rank_attack(true_pref: list[str], lab: dict[str, Any], aux_freq: collections.Counter) -> float:
    """Univariate keyless frequency-ranking attack on a static snapshot."""
    cnt = collections.Counter(lab[p] for p in true_pref)
    ordered_labels = [l for l, _ in cnt.most_common()]
    aux = [p for p, _ in aux_freq.most_common()]
    guess = {l: aux[i] for i, l in enumerate(ordered_labels) if i < len(aux)}
    return sum(1 for p in true_pref if guess.get(lab[p]) == p) / len(true_pref)
# end def rank_attack


def aux_sex_attack(
    true_pref: list[str],
    sexes: list[str],
    lab: dict[str, Any],
    aux_by_sex: dict[str, collections.Counter],
) -> float:
    """Auxiliary-conditioned LAA exploiting a plaintext `sex` column alongside encrypted `firstname`.

    For each plaintext sex stratum s in {M, F}, ranks the observed labels restricted to records
    with sex == s against the auxiliary frequency distribution for sex s.
    """
    hits = 0
    for s in ("M", "F"):
        sub_p = [p for p, sx in zip(true_pref, sexes) if sx == s]
        if not sub_p:
            continue
        # end if
        cnt = collections.Counter(lab[p] for p in sub_p)
        ordered = [l for l, _ in cnt.most_common()]
        aux = [p for p, _ in aux_by_sex[s].most_common()]
        guess = {l: aux[i] for i, l in enumerate(ordered) if i < len(aux)}
        hits += sum(1 for p in sub_p if guess.get(lab[p]) == p)
    # end for
    return hits / len(true_pref)
# end def aux_sex_attack


def query_stream_attack(
    rng: np.random.Generator,
    pf: list[str],
    lab: dict[str, Any],
    aux_freq: collections.Counter,
    q: int = 1000,
) -> float:
    """Dynamic adversary (ii-b): observes Q queries (label, rows_returned)."""
    cnt_p = collections.Counter(pf)
    prefs = list(cnt_p)
    w = np.array([cnt_p[p] for p in prefs], dtype=np.float64)
    w /= w.sum()
    size = collections.Counter(lab[p] for p in pf)
    aux_order = [p for p, _ in aux_freq.most_common()]

    qp = [prefs[i] for i in rng.choice(len(prefs), size=q, p=w)]
    ql = [lab[p] for p in qp]
    qc = collections.Counter(ql)
    used, guess = set(), {}
    for l, _ in qc.most_common():
        cand = [p for p in aux_order if p not in used and cnt_p.get(p, 0) <= size[l]]
        if cand:
            guess[l] = cand[0]
            used.add(cand[0])
        # end if
    # end for
    return sum(1 for l, p in zip(ql, qp) if guess.get(l) == p) / q
# end def query_stream_attack


def oracle_bayes(true_pref: list[str], lab: dict[str, Any]) -> float:
    """Bayes-optimal upper bound: attacker knows label -> prefixes and guesses modal prefix."""
    by: dict[Any, collections.Counter] = collections.defaultdict(collections.Counter)
    for p in true_pref:
        by[lab[p]][p] += 1
    # end for
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(true_pref)
# end def oracle_bayes


def oracle_bayes_with_sex(true_pref: list[str], sexes: list[str], lab: dict[str, Any]) -> float:
    """Bayes-optimal upper bound when plaintext `sex` is also visible to the adversary."""
    by: dict[tuple[str, Any], collections.Counter] = collections.defaultdict(collections.Counter)
    for p, sx in zip(true_pref, sexes):
        by[(sx, lab[p])][p] += 1
    # end for
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(true_pref)
# end def oracle_bayes_with_sex


def evaluate_population(pop_name: str, n: int, seeds: int) -> list[dict[str, Any]]:
    """Run multi-seed leakage evaluation for all b in [det., 2, 4, 6, 8, 10, 12, 16]."""
    pop = build_population(pop_name)
    per_b: dict[int | None, dict[str, list[float]]] = {
        b: collections.defaultdict(list) for b in [None] + BITS
    }

    for seed in range(1, seeds + 1):
        rng = np.random.default_rng(seed)
        key = hashlib.sha256(f"client-encdec-v3-seed-{seed}".encode()).digest()
        sexes, pf, pl = sample_records(rng, pop, n)
        # Independent auxiliary population sample (5x size)
        aux_sx, aux_pf, _ = sample_records(rng, pop, 5 * n)
        aux_f = collections.Counter(aux_pf)
        aux_by_sex = {
            "M": collections.Counter(p for p, s in zip(aux_pf, aux_sx) if s == "M"),
            "F": collections.Counter(p for p, s in zip(aux_pf, aux_sx) if s == "F"),
        }
        qs = rng.choice(n, size=2000)

        for bits in [None] + BITS:
            lf = compute_labels(pf, key, "firstname", bits)
            ll = compute_labels(pl, key, "surname", bits)
            tf = [lf[p] for p in pf]
            tl = [ll[p] for p in pl]
            size_f = collections.Counter(tf)
            pair = collections.Counter(zip(tf, tl))
            unique = sum(1 for k in zip(tf, tl) if pair[k] == 1) / n
            mean_rows1 = float(np.mean([size_f[tf[i]] for i in qs]))
            mean_rows2 = float(np.mean([pair[(tf[i], tl[i])] for i in qs]))

            # A-priori baselines: no labels used, guess the most frequent auxiliary prefix
            # (overall, or within each plaintext sex stratum)
            prior = sum(1 for p in pf if p == aux_f.most_common(1)[0][0]) / n
            prior_sex = sum(
                1 for p, sx in zip(pf, sexes) if p == aux_by_sex[sx].most_common(1)[0][0]
            ) / n

            acc_snap = rank_attack(pf, lf, aux_f)
            acc_sex = aux_sex_attack(pf, sexes, lf, aux_by_sex)
            acc_q = query_stream_attack(rng, pf, lf, aux_f, q=1000)
            ora = oracle_bayes(pf, lf)
            ora_sex = oracle_bayes_with_sex(pf, sexes, lf)

            # Shuffled null control
            perm = list(pf)
            rng.shuffle(perm)
            cnt = collections.Counter(tf)
            order = [l for l, _ in cnt.most_common()]
            auxo = [p for p, _ in aux_f.most_common()]
            g = {l: auxo[i] for i, l in enumerate(order) if i < len(auxo)}
            acc_null = sum(1 for t, p in zip(tf, perm) if g.get(t) == p) / n

            rec = per_b[bits]
            rec["buckets"].append(float(len(size_f)))
            rec["distinct_prefixes"].append(float(len(set(pf))))
            rec["rows_1f"].append(mean_rows1)
            rec["rows_2f"].append(mean_rows2)
            rec["unique_pair"].append(unique)
            rec["snap_attack"].append(acc_snap)
            rec["aux_sex_attack"].append(acc_sex)
            rec["query_attack"].append(acc_q)
            rec["null_attack"].append(acc_null)
            rec["prior_attack"].append(prior)
            rec["prior_sex_attack"].append(prior_sex)
            rec["oracle_bound"].append(ora)
            rec["oracle_sex_bound"].append(ora_sex)
        # end for
    # end for

    summary = []
    for bits in [None] + BITS:
        rec = per_b[bits]
        row: dict[str, Any] = {"bits": bits}
        for k, vals in rec.items():
            row[f"{k}_mean"] = float(np.mean(vals))
            row[f"{k}_sd"] = float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0
        # end for
        summary.append(row)
    # end for
    return summary
# end def evaluate_population


def write_latex_table(rows: list[dict[str, Any]], out_path: Path) -> None:
    """Write publication-ready LaTeX table (mean +/- SD across seeds)."""
    lines = [
        r"\begin{tabular}{rrrrrrrrr}",
        r"\toprule",
        r"$b$ & Buckets & Rows (1f) & Rows (2f) & Unique pair & Snap.\ LAA & +Sex LAA & Query LAA & Oracle (+Sex) \\",
        r"\midrule",
    ]
    for x in rows:
        b_lbl = "det." if x["bits"] is None else str(x["bits"])
        lines.append(
            f"{b_lbl} & "
            f"{x['buckets_mean']:.0f} & "
            f"{x['rows_1f_mean']:.0f} & "
            f"{x['rows_2f_mean']:.1f} & "
            f"{100 * x['unique_pair_mean']:.1f}\\% & "
            f"{100 * x['snap_attack_mean']:.1f}$\\pm${100 * x['snap_attack_sd']:.1f}\\% & "
            f"{100 * x['aux_sex_attack_mean']:.1f}$\\pm${100 * x['aux_sex_attack_sd']:.1f}\\% & "
            f"{100 * x['query_attack_mean']:.1f}$\\pm${100 * x['query_attack_sd']:.1f}\\% & "
            f"{100 * x['oracle_bound_mean']:.0f}\\% ({100 * x['oracle_sex_bound_mean']:.0f}\\%) \\\\"
        )
    # end for
    lines += [r"\bottomrule", r"\end{tabular}"]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
# end def write_latex_table


def main() -> None:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--out", default=None)
    ap.add_argument(
        "--population",
        choices=("synthetic", "census"),
        default="synthetic",
        help="synthetic: hand-set Zipf-Mandelbrot populations (results.json); "
        "census: empirical US Census prefix frequencies (results_census.json)",
    )
    ap.add_argument(
        "--large",
        action="store_true",
        help="census only: also run N = 100,000 with 5 seeds (slow, pure Python)",
    )
    a = ap.parse_args()

    check_against_vectors()
    if a.population == "census":
        out = a.out or "experiments/results_census.json"
        census_20k = evaluate_population("census", a.n, a.seeds)
        census_100k = evaluate_population("census", 100000, 5) if a.large else []
        res = dict(
            params=dict(
                n=a.n,
                seeds=a.seeds,
                pref=PREF,
                bits=BITS,
                python=sys.version.split()[0],
                numpy=np.__version__,
                platform=platform.platform(),
            ),
            census_20k=census_20k,
            census_100k=census_100k,
        )
        Path(out).write_text(json.dumps(res, indent=2), encoding="utf-8")
        write_latex_table(census_20k, HERE / "experiments" / "tab_leakage_census.tex")
        print(f"Wrote {out} and experiments/tab_leakage_census.tex")
        return
    # end if
    heavy_20k = evaluate_population("heavy_tail", a.n, a.seeds)
    compact_20k = evaluate_population("compact_366", a.n, a.seeds)
    heavy_100k = evaluate_population("heavy_tail", 100000, 5)

    res = dict(
        params=dict(
            n=a.n,
            seeds=a.seeds,
            pref=PREF,
            bits=BITS,
            python=sys.version.split()[0],
            numpy=np.__version__,
            platform=platform.platform(),
        ),
        heavy_tail_20k=heavy_20k,
        compact_366_20k=compact_20k,
        heavy_tail_100k=heavy_100k,
    )
    Path(a.out or "experiments/results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    write_latex_table(heavy_20k, HERE / "experiments" / "tab_leakage.tex")
    write_latex_table(compact_20k, HERE / "experiments" / "tab_leakage_compact.tex")
    print("Wrote experiments/results.json and experiments/tab_leakage.tex")
    for x in heavy_20k:
        b_lbl = "det." if x["bits"] is None else f"{x['bits']:2d}b"
        print(
            f"heavy_tail 20k {b_lbl}: buckets={x['buckets_mean']:.0f}, "
            f"1f={x['rows_1f_mean']:.0f}, 2f={x['rows_2f_mean']:.1f}, "
            f"uniq={100*x['unique_pair_mean']:.1f}%, "
            f"snap={100*x['snap_attack_mean']:.1f}%, +sex={100*x['aux_sex_attack_mean']:.1f}%, "
            f"query={100*x['query_attack_mean']:.1f}%, oracle={100*x['oracle_bound_mean']:.0f}% ({100*x['oracle_sex_bound_mean']:.0f}%)"
        )
    # end for
# end def main


if __name__ == "__main__":
    main()
# end if
