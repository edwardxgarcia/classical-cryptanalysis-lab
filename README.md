# Classical Cryptanalysis Lab

Reproducible, ciphertext-only attacks on three classical ciphers, written in Python with
no external dependencies. Each attack recovers the key on its own, and every answer
is **independently verified**: the recovered key must re-encrypt the recovered plaintext
into the exact original ciphertext.

| Cipher | Attack | Key idea |
|---|---|---|
| Caesar | Try all 26 shifts | Pick the shift whose output has English letter frequencies (chi-squared test) |
| Vigenère | Key length, then column-by-column | Index of coincidence finds the key length; each column is then a Caesar cipher |
| Repeating-key XOR | Solve every key size | Each key byte is a single-byte XOR; keep the shortest key that scores almost as well as the best |

## Results

`python benchmark.py`: exact key recovery on fresh random keys, 20 trials per cell, fixed seed 7.

| Cipher | 100 chars | 200 chars | 400 chars |
|---|---|---|---|
| Caesar | 20/20 | 20/20 | 20/20 |
| Vigenère (key 3–7) | 4/20 | 16/20 | 20/20 |
| Repeating XOR (key 2–6) | 18/20 | 19/20 | 20/20 |

**What this shows:** frequency attacks need enough text. A 7-letter Vigenère key on 100
characters leaves only about 14 letters per column, which is too few for letter statistics
to work reliably. By 400 characters, all three attacks recover every key.

## How each attack works

**Caesar.** There are only 26 possible shifts. Each candidate plaintext is scored by how
far its letter counts are from normal English (chi-squared). The lowest score wins.

**Vigenère.** For each possible key length *k*, the letters are split into *k* columns.
With the right *k*, every column was shifted by the same key letter, so its *index of
coincidence* rises to the English value (about 0.067). Wrong lengths stay near random
(about 0.038). Multiples of the real length (10 or 15 for a 5-letter key) score just as
high, so the attack keeps the **shortest** length that scores within 85% of the best.
Each column is then broken as a Caesar cipher.

**Repeating-key XOR.** For each key size, every column of bytes is a single-byte XOR,
broken by trying all 256 values and scoring the output as English text. Longer keys
always fit slightly better, because they have more freedom per column, so the attack
keeps the **shortest key whose score is within 3% of the best**.

## Lessons from debugging

The first version failed 5 of 24 tests, and both failures were the same mistake: trusting
the single best score.

- **Vigenère:** a fixed IoC cutoff rejected the true key length (0.0597 vs. a 0.0606
  cutoff) and picked 15, a multiple of the real length 5. Fix: a *relative* rule, the
  shortest length within 85% of the best.
- **XOR:** ranking key sizes by Hamming distance chose large multiples of the real key,
  which then overfit. Fix: solve every size and prefer the shortest near-best key.

## Reproduce

```bash
python -m pytest -q        # 24 tests: known-answer checks + all stored test vectors
python benchmark.py        # regenerates the results table above
python make_vectors.py     # regenerates test_vectors/*.json (seed 20261215)
```

Requires Python 3.10+ and `pytest` for the tests.

## Layout

```
cryptolab/ciphers.py    reference implementations (ground truth)
cryptolab/analysis.py   attacks and statistics (chi-squared, IoC, Hamming distance)
cryptolab/verify.py     independent re-encryption checks
cryptolab/corpus.py     original English sample texts
test_vectors/           fixed key/plaintext/ciphertext sets in JSON
tests/                  pytest suite
benchmark.py            success-rate measurements
```

## Notes

- Classical ciphers are broken by design. This project is for learning and for showing a
  reproducible analysis workflow, not for protecting real data.
- Built with an AI coding assistant. I directed the design, ran and debugged the tests,
  and can explain every attack step.
