"""Reference implementations of three classical ciphers.

These are intentionally small and readable. They are the "ground truth" that the
attacks in analysis.py are checked against.
"""

from __future__ import annotations

ALPHABET = "abcdefghijklmnopqrstuvwxyz"


def _shift_letter(ch: str, k: int) -> str:
    """Shift one letter by k positions, keeping case. Non-letters pass through."""
    if ch.isalpha() and ch.isascii():
        base = ord("A") if ch.isupper() else ord("a")
        return chr((ord(ch) - base + k) % 26 + base)
    return ch


# ---------------------------------------------------------------- Caesar
def caesar_encrypt(plaintext: str, shift: int) -> str:
    return "".join(_shift_letter(c, shift) for c in plaintext)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)


# ---------------------------------------------------------------- Vigenère
def _key_shifts(key: str) -> list[int]:
    key = key.lower()
    if not key or not all(c in ALPHABET for c in key):
        raise ValueError("Vigenère key must be non-empty and letters only")
    return [ALPHABET.index(c) for c in key]


def vigenere_encrypt(plaintext: str, key: str, sign: int = 1) -> str:
    """Encrypt with a Vigenère key. The key only advances on letters."""
    shifts = _key_shifts(key)
    out, i = [], 0
    for c in plaintext:
        if c.isalpha() and c.isascii():
            out.append(_shift_letter(c, sign * shifts[i % len(shifts)]))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    return vigenere_encrypt(ciphertext, key, sign=-1)


# ---------------------------------------------------------------- Repeating-key XOR
def repeating_xor(data: bytes, key: bytes) -> bytes:
    """XOR every byte with the key, repeating the key. Same call encrypts and decrypts."""
    if not key:
        raise ValueError("XOR key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
