"""Independent checks: a recovered key is only accepted if it re-creates the ciphertext."""

from __future__ import annotations

from .ciphers import caesar_encrypt, repeating_xor, vigenere_encrypt


def verify_caesar(ciphertext: str, shift: int, plaintext: str) -> bool:
    return caesar_encrypt(plaintext, shift) == ciphertext


def verify_vigenere(ciphertext: str, key: str, plaintext: str) -> bool:
    return vigenere_encrypt(plaintext, key) == ciphertext


def verify_xor(ciphertext: bytes, key: bytes, plaintext: bytes) -> bool:
    return repeating_xor(plaintext, key) == ciphertext
