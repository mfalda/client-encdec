# Leakage of bucketed search labels

`bucket_leakage.py` measures, for labels of `b` bits (HMAC of the first 3 normalised characters, as
`searchTag`), the size of the buckets, the false positives, the share of records identified by the pair
of labels, and two keyless frequency attacks (on a stored copy of the database, and on a stream of
queries). `make_tables.py` writes `tab_leakage.tex`. Results: `results.json` (parameters and library
versions included).

    pip install faker numpy
    python3 -I experiments/bucket_leakage.py --n 20000 --seed 1
    python3 -I experiments/make_tables.py

Limits to keep in mind:
* Names are those of Faker: `en_US` has US Census frequencies; `it_IT` is a flat list (no frequencies).
  First names and surnames are drawn independently. They are not real clinical data.
* Only 3-character prefixes were tested; there are 366 (en_US) and 249 (it_IT) distinct ones, so labels
  of more than about 9 bits add little.
* The attacks are simple (rank matching). Their accuracy is a lower bound of what an attacker can do;
  the "oracle bound" is an upper bound for an attacker able to compute labels (e.g. with a session).
* Controls: label/record link shuffled (null) and deterministic prefix, `b = det.` (positive).
