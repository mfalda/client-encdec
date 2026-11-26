"""Fit Zipf-Mandelbrot parameters to real 3-char prefix frequencies and compare them with the
hand-set parameters of bucket_leakage.py.

Data: US Census 2010 surnames and 2020 first names (by sex), as shipped in the PyPI package
`ethnicolr` (pip install ethnicolr==2.0.0; no network access needed once installed).
Names occurring fewer than 100 times are aggregated by the Census in "ALL OTHER NAMES",
which is dropped: vocabulary sizes are therefore lower bounds.
No randomness is involved (maximum likelihood, L-BFGS-B).
Run: python experiments/fit_prefix_zm.py   -> experiments/prefix_fit_results.json
"""
import sys, unicodedata, json, importlib.util
from pathlib import Path
import numpy as np, pandas as pd
from scipy.optimize import minimize
import scipy

def norm(t):
    t = unicodedata.normalize("NFKD", t).upper().lower()
    t = "".join(c for c in t if not unicodedata.category(c).startswith("M"))
    t = unicodedata.normalize("NFC", t)
    return "".join(c for c in t if not (c.isspace() or c in "_-'’ʼ"))

def prefix_counts(names, counts, n=3, min_count=100):
    s = pd.Series(counts.values, index=[norm(x)[:n] for x in names]).groupby(level=0).sum()
    s = s[(s.index != "") & (s >= min_count)]
    return s.sort_values(ascending=False)

def zm_logp(V, s, q):
    k = np.arange(1, V + 1, dtype=float)
    lw = -s * np.log(k + q)
    return lw - np.log(np.exp(lw).sum())

def fit(counts_sorted):
    c = counts_sorted.values.astype(float); V = len(c)
    nll = lambda th: -(c * zm_logp(V, th[0], th[1])).sum()
    best = None
    for s0, q0 in [(1.0, 1.0), (1.2, 4.0), (0.8, 0.5), (1.5, 20.0)]:
        r = minimize(nll, [s0, q0], method="L-BFGS-B", bounds=[(0.05, 6), (-0.99, 500)])
        if best is None or r.fun < best.fun: best = r
    return best.x, V, best.fun

def stats(p):
    p = np.asarray(p); p = p / p.sum()
    return dict(V=int(len(p)), top1=float(p[0]), top10=float(p[:10].sum()), top100=float(p[:100].sum()),
                eff=float(1 / (p ** 2).sum()), H_bits=float(-(p[p > 0] * np.log2(p[p > 0])).sum()))

def ks(emp, fit_p):
    return float(np.abs(np.cumsum(emp / emp.sum()) - np.cumsum(fit_p)).max())

out = {"versions": dict(python=sys.version.split()[0], numpy=np.__version__, pandas=pd.__version__, scipy=scipy.__version__)}
OUT = Path(__file__).resolve().parent / "prefix_fit_results.json"
base = Path(importlib.util.find_spec("ethnicolr").submodule_search_locations[0]) / "data" / "census"
sn = pd.read_parquet(base / "census_2010.parquet")
fn = pd.read_parquet(base / "census_2020_first_names.parquet")
assert len(sn) == 162253 and sn.loc[sn.name == "SMITH", "count"].iloc[0] == 2442977  # matches census.gov page
# drop the aggregate "ALL OTHER NAMES" row (names below the 100-occurrence threshold): it is not a name
sn = sn[sn.name != "ALL OTHER NAMES"].reset_index(drop=True)
fn = fn[fn.name != "ALL OTHER NAMES"].reset_index(drop=True)

res = {}
def run(label, names, counts, hand):
    pc = prefix_counts(names, counts)
    th, V, f = fit(pc)
    emp = pc.values.astype(float)
    mle = np.exp(zm_logp(V, *th))
    hs, hq, hV = hand
    hv = np.exp(zm_logp(hV, hs, hq))
    # NLL of hand-set parameters on the real data (truncate/pad to the observed vocabulary V)
    hand_on_real = np.exp(zm_logp(V, hs, hq))
    nll_hand = float(-(emp * np.log(hand_on_real)).sum())
    n_tot = emp.sum()
    res[label] = dict(
        n_names=int(len(names)), mass=float(n_tot), V_prefix=int(V),
        mle_s=float(th[0]), mle_q=float(th[1]), ks_mle=ks(emp, mle),
        hand_s=hs, hand_q=hq, hand_V=hV, ks_hand_same_V=ks(emp, hand_on_real),
        nll_per_obs_mle=float(f / n_tot), nll_per_obs_hand=float(nll_hand / n_tot),
        empirical=stats(emp), mle_model=stats(mle), hand_model=stats(hv))
    return pc

pc_l = run("surname_2010", sn["name"], sn["count"], (1.08, 8.0, 4500))
male = fn["count"] * fn["pctmale"] / 100.0
female = fn["count"] * fn["pctfemale"] / 100.0
pc_m = run("first_male_2020", fn["name"], male, (1.22, 4.5, 720))
pc_f = run("first_female_2020", fn["name"], female, (1.22, 4.5, 720))
# overlap between sexes (prefix present in both, share of mass)
shared = pc_m.index.intersection(pc_f.index)
res["unisex_overlap"] = dict(
    shared_prefixes=int(len(shared)), V_male=int(len(pc_m)), V_female=int(len(pc_f)),
    mass_share_male=float(pc_m[shared].sum() / pc_m.sum()), mass_share_female=float(pc_f[shared].sum() / pc_f.sum()),
    union=int(len(pc_m.index.union(pc_f.index))))
out["results"] = res
json.dump(out, open(OUT, "w"), indent=2)

# ---- impact checks (analytic, not simulated) ----
def zmw(V,s,q):
    return np.exp(zm_logp(V,s,q))
def mixed_hand():
    # as in bucket_leakage.build_population: male vocab = 680 male + 40 unisex, female = 680 female + same 40 unisex
    wm=zmw(720,1.22,4.5); wf=zmw(720,1.22,4.5)
    d={}
    for i,w in enumerate(wm): d["m%d"%i if i<680 else "u%d"%(i-680)]=d.get("m%d"%i if i<680 else "u%d"%(i-680),0)+0.5*w
    for i,w in enumerate(wf): d["f%d"%i if i<680 else "u%d"%(i-680)]=d.get("f%d"%i if i<680 else "u%d"%(i-680),0)+0.5*w
    return pd.Series(d)
def impact(label, mixed, pm, pf):
    c2=float((mixed**2).sum())
    r={"sum_p2":c2,"top1_mixed":float(mixed.max()),
       "top1_by_sex_avg":float(0.5*pm.max()+0.5*pf.max())}
    for b in (4,6):
        r["rows1f_b%d_N20k"%b]=20000*(c2+(1-c2)/2**b)
        r["rows1f_b%d_N100k"%b]=100000*(c2+(1-c2)/2**b)
    return r
hm=pd.Series(zmw(720,1.22,4.5)); 
hand_mixed=mixed_hand()
impact_res={"first_hand_model":impact("hand",hand_mixed,hm,hm)}
pm=pc_m/pc_m.sum(); pf=pc_f/pc_f.sum()
idx=pm.index.union(pf.index)
mixed_real=(0.5*pm.reindex(idx).fillna(0)+0.5*pf.reindex(idx).fillna(0))
impact_res["first_real_2020"]=impact("real",mixed_real,pm,pf)
pl=pc_l/pc_l.sum()
c2=float((pl**2).sum()); impact_res["surname_real_2010"]={"sum_p2":c2,"top1":float(pl.max()),"top_prefixes":list(pl.index[:8])}
impact_res["first_real_top_prefixes_male"]=list(pm.index[:8]); impact_res["first_real_top_prefixes_female"]=list(pf.index[:8])
res["impact"]=impact_res

# ---- prefix counts used by bucket_leakage.py --population census (public US Census data, 3-char normalised prefixes) ----
CENSUS_OUT = Path(__file__).resolve().parent / "census_prefix_counts.json"
json.dump({"source": "US Census 2010 surnames; 2020 first names by sex (ethnicolr 2.0.0); names < 100 occurrences are not published",
           "prefix_len": 3, "min_count": 100,
           "surname": {k: int(v) for k, v in pc_l.items()},
           "male": {k: int(round(v)) for k, v in pc_m.items()},
           "female": {k: int(round(v)) for k, v in pc_f.items()}},
          open(CENSUS_OUT, "w"), indent=0, sort_keys=True)
json.dump(out, open(OUT, "w"), indent=2)
print(json.dumps(impact_res, indent=1))
