# Leakage of bucketed search labels

`bucket_leakage.py` measures, for labels of `b` bits (HMAC of the first 3 normalised characters, as
`searchTag`), the size of the buckets, the false positives, the share of records identified by the pair
of labels, and two keyless frequency attacks (on a stored copy of the database, and on a stream of
queries). `make_tables.py` writes `tab_leakage.tex`. Results: `results.json` (parameters and library
versions included).

    pip install faker numpy
    python3 -I experiments/bucket_leakage.py --n 20000 --seeds 1
    python3 -I experiments/make_tables.py

`results.json` also holds `top_combinations`: of the 100 x 100 = 10,000 combinations of the 100 most common
Faker `en_US` first names and surnames (weights: see the first limit below), the share singled out by the pair of
3-character prefixes (no random numbers; 5,508 of 10,000 = 55.1%). Controls: with whole names every
combination is singled out, and with 1-character prefixes fewer than with 3. The first-name weights of
Faker merge female and male names, and "most common" refers to those weights.

Code style: type annotations and block-closing comments as in `stile-Python.md` (Marco's rules).

Limits to keep in mind:
* Names are those of Faker: `en_US` has weights derived from US data (first names: SSA top 200 per decade,
  1960s-1990s; surnames: top 1000 from US Census data, as stated in the Faker source); `it_IT` is a flat
  list (no frequencies). The lists depend on the version of Faker (40.63.0 here).
  First names and surnames are drawn independently. They are not real clinical data.
* Only 3-character prefixes were tested; there are 366 (en_US) and 249 (it_IT) distinct ones, so labels
  of more than about 9 bits add little.
* The attacks are simple (rank matching). Their accuracy is a lower bound of what an attacker can do;
  the "oracle bound" is an upper bound for an attacker able to compute labels (e.g. with a session).
* Controls: label/record link shuffled (null) and deterministic prefix, `b = det.` (positive).
