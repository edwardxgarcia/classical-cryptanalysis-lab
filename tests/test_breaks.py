"""Every attack must recover the exact key, and the key must re-create the ciphertext."""

import json
from pathlib import Path

import pytest

from cryptolab.analysis import (break_caesar, break_repeating_xor, break_vigenere,
                                hamming_distance, index_of_coincidence)
from cryptolab.ciphers import caesar_decrypt, caesar_encrypt, repeating_xor, vigenere_decrypt, vigenere_encrypt
from cryptolab.verify import verify_caesar, verify_vigenere, verify_xor

VEC = Path(__file__).parent.parent / "test_vectors"


def load(name):
    return json.loads((VEC / f"{name}.json").read_text())


# ---- the ciphers themselves round-trip correctly
def test_roundtrips():
    text = "Hello, World! 123"
    assert caesar_decrypt(caesar_encrypt(text, 7), 7) == text
    assert vigenere_decrypt(vigenere_encrypt(text, "lemon"), "lemon") == text
    assert repeating_xor(repeating_xor(text.encode(), b"key"), b"key") == text.encode()


# ---- known-answer checks for the helper statistics
def test_hamming_known_answer():
    # Classic example: these two strings differ in 37 bits.
    assert hamming_distance(b"this is a test", b"wokka wokka!!!") == 37


def test_ioc_ranges():
    assert index_of_coincidence("aaaa") == 1.0
    assert index_of_coincidence("abcd") == 0.0


# ---- attacks against the stored test vectors
@pytest.mark.parametrize("v", load("caesar"), ids=lambda v: v["id"])
def test_break_caesar(v):
    r = break_caesar(v["ciphertext"])
    assert r.key == v["key"]
    assert verify_caesar(v["ciphertext"], r.key, r.plaintext)


@pytest.mark.parametrize("v", load("vigenere"), ids=lambda v: v["id"])
def test_break_vigenere(v):
    r = break_vigenere(v["ciphertext"])
    assert r.key == v["key"]
    assert verify_vigenere(v["ciphertext"], r.key, r.plaintext)


@pytest.mark.parametrize("v", load("xor"), ids=lambda v: v["id"])
def test_break_xor(v):
    ct = bytes.fromhex(v["ciphertext_hex"])
    r = break_repeating_xor(ct)
    assert r.key.hex() == v["key_hex"]
    assert verify_xor(ct, r.key, r.plaintext)


# ---- regression: keys with repeated letters fooled the first key-length rule
def test_vigenere_key_with_repeated_letters():
    from cryptolab.corpus import TEXTS
    ct = vigenere_encrypt(TEXTS[1], "kraken")
    r = break_vigenere(ct)
    assert r.key == "kraken"
    assert verify_vigenere(ct, r.key, r.plaintext)


# ---- verification must reject a self-consistent but wrong answer
def test_verify_rejects_wrong_key():
    from cryptolab.corpus import TEXTS
    ct = vigenere_encrypt(TEXTS[1], "kraken")
    wrong_pt = vigenere_decrypt(ct, "kra")
    assert vigenere_encrypt(wrong_pt, "kra") == ct        # consistent...
    assert not verify_vigenere(ct, "kra", wrong_pt)       # ...but rejected as not English
