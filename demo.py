"""Step-by-step demo: crack a Vigenère cipher without knowing the key.

Run:  python demo.py            (uses the key "kraken")
      python demo.py lemonade   (try your own key, letters only)
"""

import sys

from cryptolab.analysis import break_vigenere, vigenere_key_length_scores
from cryptolab.ciphers import vigenere_encrypt
from cryptolab.corpus import TEXTS
from cryptolab.verify import verify_vigenere


def main(key: str = "kraken"):
    ct = vigenere_encrypt(TEXTS[1], key)
    print("Ciphertext:")
    print("  " + ct[:70] + " ...\n")

    print("Step 1  Index of coincidence by key length (English ~0.067, random ~0.038)")
    for k, v in vigenere_key_length_scores(ct, 12).items():
        print(f"  length {k:>2}: {v:.4f}  " + "#" * int(v * 600))

    r = break_vigenere(ct)
    print(f'\nStep 2  Shortest length that decrypts to real English -> key = "{r.key}"\n')
    print("Recovered plaintext:")
    print("  " + r.plaintext[:70] + " ...\n")
    print("Verify (re-encrypts exactly AND reads as English):", verify_vigenere(ct, r.key, r.plaintext))


if __name__ == "__main__":
    main(sys.argv[1].lower() if len(sys.argv) > 1 else "kraken")
