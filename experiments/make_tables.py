"""Builds experiments/tab_leakage.tex from experiments/results.json (en_US population)."""
import json
from pathlib import Path
here = Path(__file__).resolve().parent
r = json.load(open(here / "results.json")); pop = "en_US"
dyn = {(x["bits"], x["queries"]): x for x in r["dynamic"][pop]}
lines = [r"\begin{tabular}{rrrrrrrr}", r"\toprule",
 r"$b$ & Buckets & Rows (1 field) & Rows (2 fields) & Unique pair & Attack (snapshot) & Attack (queries) & Oracle bound \\",
 r"\midrule"]
for x in r["static"][pop]:
    b = x["bits"]; d = dyn[(b, 1000)]
    lines.append(f"{'det.' if b is None else b} & {x['buckets']} & {x['mean_rows_one_field']:.0f} & "
                 f"{x['mean_rows_two_fields']:.1f} & {100*x['unique_pair']:.0f}\\% & "
                 f"{100*x['rank_attack']:.1f}\\% & {100*d['acc']:.1f}\\% & {100*x['oracle_bound']:.0f}\\% \\\\")
lines += [r"\bottomrule", r"\end{tabular}"]
(here / "tab_leakage.tex").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
