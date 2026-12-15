# Classical Cryptanalysis Lab

Reproducible, ciphertext-only attacks on three classical ciphers, written in Python with
no external dependencies. Each attack recovers the key on its own, and every answer is
**checked twice**: the recovered key must re-encrypt the recovered plaintext into the exact
original ciphertext, *and* the plaintext must statistically read as English. (The first
check alone proves nothing: a wrong key also re-encrypts its own wrong plaintext
perfectly. See "Lessons from debugging".)

| Cipher | Attack | Key idea |
|---|---|---|
| Caesar | Try all 26 shifts | Pick the shift whose output has English letter frequencies (chi-squared test) |
| Vigenère | Key length, then column-by-column | Index of coincidence shortlists key lengths; each is solved as Caesar columns, and the shortest that reads as English wins |
| Repeating-key XOR | Solve every key size | Each key byte is a single-byte XOR; keep the shortest key that scores almost as well as the best |

## Results

`python benchmark.py`: exact key recovery on fresh random keys, 20 trials per cell, fixed seed 7.

| Cipher | 100 chars | 200 chars | 400 chars |
|---|---|---|---|
| Caesar | 20/20 | 20/20 | 20/20 |
| Vigenère (key 3–7) | 4/20 | 18/20 | 20/20 |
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
(about 0.038). IoC only shortlists candidates (everything within 85% of the best score),
because it can be fooled (see below). Each candidate is solved column by column as a
Caesar cipher, shortest first, and the first plaintext whose chi-squared is English-like
(at most 60; real English scored 14–30 in testing, wrong keys 100+) wins.

**Repeating-key XOR.** For each key size, every column of bytes is a single-byte XOR,
broken by trying all 256 values and scoring the output as English text. Longer keys
always fit slightly better, because they have more freedom per column, so the attack
keeps the **shortest key whose score is within 3% of the best**.

## Lessons from debugging

Every fix below came from a test or a live demo that failed. The common thread:
trusting a single score, or a check that cannot actually fail.

- **Vigenère:** a fixed IoC cutoff rejected the true key length (0.0597 vs. a 0.0606
  cutoff) and picked 15, a multiple of the real length 5. Fix: a *relative* rule, the
  shortest length within 85% of the best.
- **XOR:** ranking key sizes by Hamming distance chose large multiples of the real key,
  which then overfit. Fix: solve every size and prefer the shortest near-best key.
- **Keys with repeated letters:** the key `kraken` (k-r-a-k-e-n) made key length 3 look
  English-like, so the attack returned `kra` and half-garbled text. Fix: fully solve each
  shortlisted length and require the plaintext itself to read as English.
- **Comparing scores across key lengths:** longer keys always fit letter statistics a bit
  better (fewer letters per column), so "lowest chi-squared wins" chose wrong 15–18 letter
  keys. Fix: an *absolute* English test, taking the shortest length that passes.
- **A verification that couldn't fail:** "re-encrypt and compare" returned `True` for the
  wrong `kra` answer, because a wrong key re-encrypts its own wrong plaintext perfectly.
  Fix: verification now also requires English-like plaintext, and a regression test
  (`test_verify_rejects_wrong_key`) proves that a self-consistent wrong answer is rejected.

## Reproduce

```bash
python -m pytest -q        # 26 tests: known answers, all stored vectors, and regression tests
python demo.py             # step-by-step crack of a Vigenère cipher (try: python demo.py lemonade)
python benchmark.py        # regenerates the results table above
python make_vectors.py     # regenerates test_vectors/*.json (seed 20261215)
```

Requires Python 3.10+ and `pytest` for the tests.

## Layout

```
cryptolab/ciphers.py    reference implementations (ground truth)
cryptolab/analysis.py   attacks and statistics (chi-squared, IoC, Hamming distance)
cryptolab/verify.py     consistency (re-encryption) + plausibility (reads as English) checks
cryptolab/corpus.py     original English sample texts
test_vectors/           fixed key/plaintext/ciphertext sets in JSON
tests/                  pytest suite
benchmark.py            success-rate measurements
demo.py                 step-by-step walkthrough of one attack
```

## Notes

- Classical ciphers are broken by design. This project is for learning and for showing a
  reproducible analysis workflow, not for protecting real data.
- Built with an AI coding assistant. I directed the design, ran and debugged the tests,
  and can explain every attack step.
