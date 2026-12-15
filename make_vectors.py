"""Regenerate test_vectors/*.json deterministically (fixed seed)."""

import json
import random
from pathlib import Path

from cryptolab.ciphers import caesar_encrypt, repeating_xor, vigenere_encrypt
from cryptolab.corpus import TEXTS

SEED = 20261215
OUT = Path(__file__).parent / "test_vectors"


def main():
    rng = random.Random(SEED)
    OUT.mkdir(exist_ok=True)
    caesar, vig, xor = [], [], []
    for i, text in enumerate(TEXTS):
        shift = rng.randrange(1, 26)
        caesar.append({"id": f"caesar-{i}", "plaintext": text, "key": shift,
                       "ciphertext": caesar_encrypt(text, shift)})
        for length in (3, 5, 7):
            key = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(length))
            vig.append({"id": f"vigenere-{i}-k{length}", "plaintext": text, "key": key,
                        "ciphertext": vigenere_encrypt(text, key)})
        for length in (2, 4, 6):
            key = bytes(rng.randrange(256) for _ in range(length))
            xor.append({"id": f"xor-{i}-k{length}", "plaintext": text, "key_hex": key.hex(),
                        "ciphertext_hex": repeating_xor(text.encode(), key).hex()})
    for name, data in (("caesar", caesar), ("vigenere", vig), ("xor", xor)):
        (OUT / f"{name}.json").write_text(json.dumps(data, indent=2))
    print(f"wrote {len(caesar)} caesar, {len(vig)} vigenere, {len(xor)} xor vectors (seed {SEED})")


if __name__ == "__main__":
    main()
