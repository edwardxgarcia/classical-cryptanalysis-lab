"""Measure attack success on fresh random keys at different text lengths.

Run:  python benchmark.py
Output is deterministic (fixed seed), so anyone can reproduce the table in the README.
"""

import random

from cryptolab.analysis import break_caesar, break_repeating_xor, break_vigenere
from cryptolab.ciphers import caesar_encrypt, repeating_xor, vigenere_encrypt
from cryptolab.corpus import TEXTS

SEED = 7
TRIALS = 20
LENGTHS = (100, 200, 400)


def run():
    rng = random.Random(SEED)
    text = " ".join(TEXTS)
    rows = []
    for n in LENGTHS:
        ok = {"Caesar": 0, "Vigenere (key 3-7)": 0, "Repeating XOR (key 2-6)": 0}
        for _ in range(TRIALS):
            start = rng.randrange(0, len(text) - n)
            pt = text[start:start + n]
            s = rng.randrange(1, 26)
            ok["Caesar"] += break_caesar(caesar_encrypt(pt, s)).key == s
            k = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(3, 7)))
            ok["Vigenere (key 3-7)"] += break_vigenere(vigenere_encrypt(pt, k)).key == k
            xk = bytes(rng.randrange(256) for _ in range(rng.randint(2, 6)))
            ok["Repeating XOR (key 2-6)"] += break_repeating_xor(repeating_xor(pt.encode(), xk)).key == xk
        rows.append((n, ok))
    print(f"Exact key recovery over {TRIALS} random trials per cell (seed {SEED})\n")
    names = list(rows[0][1])
    w = max(len(n) for n in names) + 2
    print("Cipher".ljust(w) + "".join(f"{n} chars".rjust(12) for n, _ in rows))
    print("-" * (w + 12 * len(rows)))
    for name in names:
        print(name.ljust(w) + "".join(f"{ok[name]}/{TRIALS}".rjust(12) for _, ok in rows))

if __name__ == "__main__":
    run()
