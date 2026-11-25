"""Builds experiments/tab_leakage.tex from experiments/results.json (en_US population)."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
POP = "en_US"


def build_table(results: dict) -> list[str]:
    """Lines of the LaTeX table: one row per label size, the deterministic prefix first."""
    dyn = {(x["bits"], x["queries"]): x for x in results["dynamic"][POP]}
    lines = [r"\begin{tabular}{rrrrrrrr}", r"\toprule",
             r"$b$ & Buckets & Rows (1 field) & Rows (2 fields) & Unique pair & Attack (snapshot) & Attack (queries) & Oracle bound \\",
             r"\midrule"]
    for x in results["static"][POP]:
        b = x["bits"]
        d = dyn[(b, 1000)]
        lines.append(f"{'det.' if b is None else b} & {x['buckets']} & {x['mean_rows_one_field']:.0f} & "
                     f"{x['mean_rows_two_fields']:.1f} & {100 * x['unique_pair']:.0f}\\% & "
                     f"{100 * x['rank_attack']:.1f}\\% & {100 * d['acc']:.1f}\\% & {100 * x['oracle_bound']:.0f}\\% \\\\")
    # end for
    return lines + [r"\bottomrule", r"\end{tabular}"]
# end def build_table


def main() -> None:
    """Read results.json and write tab_leakage.tex next to it."""
    with open(HERE / "results.json") as fp:
        results = json.load(fp)
    # end with
    lines = build_table(results)
    (HERE / "tab_leakage.tex").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
# end def main


if __name__ == "__main__":
    main()
# end if
