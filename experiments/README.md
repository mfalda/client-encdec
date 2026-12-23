# Leakage of bucketed search labels

`bucket_leakage.py` measures, for labels of `b` bits (HMAC of the first 3 normalised characters, as
`searchTag`), the size of the buckets, the share of records identified by the pair of labels, three
keyless frequency attacks (snapshot ranking, ranking within plaintext `sex` strata — referred to as
`gender` in the paper — and a stream of 1,000 queries), the Bayes-optimal oracle bound, a shuffled null
control, and two a-priori baselines (guess the most frequent prefix without using any label, overall and
within `sex` strata).
Parameters and library versions are saved in the results files.

    pip install numpy
    python3 -I experiments/bucket_leakage.py --population census            # experiments/results_census.json
    python3 -I experiments/bucket_leakage.py --population census --large    # plus N = 100,000, 5 seeds (slow)
    python3 -I experiments/bucket_leakage.py                                # synthetic: experiments/results.json

Options must be spelled in full (`--seeds 1`, not `--seed 1`). Defaults: `--n 20000 --seeds 20`.
The tables `tab_leakage_census.tex`, `tab_leakage.tex` and `tab_leakage_compact.tex` are written by
`bucket_leakage.py` itself. `make_tables.py` is obsolete (it expects an older `results.json` layout).

Populations:
* `census` (the one reported in the paper): prefixes drawn from the empirical 3-character prefix
  frequencies of US Census 2010 surnames and 2020 first names by sex, stored in
  `census_prefix_counts.json`. That file is written by `fit_prefix_zm.py`
  (`pip install ethnicolr==2.0.0 pandas scipy` for its data; it also fits Zipf-Mandelbrot laws and compares
  them with the hand-set parameters, see `prefix_fit_results.json`).
* `synthetic` (default): hand-set Zipf-Mandelbrot populations (`heavy_tail`, with 97% sex-specific
  first-name prefixes, not fitted to data; `compact_366`, a saturation control with the vocabulary size of
  Faker `en_US`). The Census data show that 99.5% of the first-name prefix mass is shared by both sexes, so
  the effect of `sex` in `heavy_tail` is a sensitivity case, not an estimate.

Limits to keep in mind:
* US names, used as a representative Latin-script baseline; no country-specific calibration. Names with
  fewer than 100 occurrences are not published by the Census, so the vocabularies are lower bounds.
* First name, surname and `sex` (49:51) are drawn independently. Not real clinical data.
* Only 3-character prefixes were tested.
* The attacks are simple (rank matching). Their accuracy is a lower bound of what an attacker can do;
  the oracle bound is an upper bound for an attacker able to compute labels (e.g. with a session).
* Controls: label/record link shuffled (null), deterministic prefix `b = det.` (positive; oracle 100%),
  and the a-priori baselines (the relevant reference: the shuffled null lies below it).

Code style: type annotations and block-closing comments as in `stile-Python.md` (Marco's rules).
