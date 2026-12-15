"""Checks that a recovered answer is both consistent and plausible.

Important: re-encrypting the recovered plaintext with the recovered key only proves the
two are consistent with each other. A WRONG key also passes that check, because its
wrong plaintext re-encrypts to the same ciphertext. So each check also requires the
plaintext to look like English. That second test is what actually catches wrong keys.
"""

from __future__ import annotations

from .analysis import ENGLISH_CHI_LIMIT as MAX_CHI_SQUARED
from .analysis import _english_byte_score, chi_squared
from .ciphers import caesar_encrypt, repeating_xor, vigenere_encrypt

MIN_XOR_BYTE_SCORE = 6.0     # average per-byte English score; garbage goes negative


def looks_english(text: str) -> bool:
    return chi_squared(text) <= MAX_CHI_SQUARED


def verify_caesar(ciphertext: str, shift: int, plaintext: str) -> bool:
    return caesar_encrypt(plaintext, shift) == ciphertext and looks_english(plaintext)


def verify_vigenere(ciphertext: str, key: str, plaintext: str) -> bool:
    return vigenere_encrypt(plaintext, key) == ciphertext and looks_english(plaintext)


def verify_xor(ciphertext: bytes, key: bytes, plaintext: bytes) -> bool:
    consistent = repeating_xor(plaintext, key) == ciphertext
    return consistent and _english_byte_score(plaintext) / max(len(plaintext), 1) >= MIN_XOR_BYTE_SCORE
