"""Ciphertext-only attacks on the ciphers in ciphers.py.

Every attack returns the recovered key plus the decrypted text, so a result can
always be checked independently: re-encrypt the plaintext with the key and
compare it to the original ciphertext (see verify.py).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .ciphers import ALPHABET, caesar_decrypt, repeating_xor, vigenere_decrypt

# Relative frequency of letters in typical English text (percent).
ENGLISH_FREQ = {
    "a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.70, "f": 2.23, "g": 2.02,
    "h": 6.09, "i": 6.97, "j": 0.15, "k": 0.77, "l": 4.03, "m": 2.41, "n": 6.75,
    "o": 7.51, "p": 1.93, "q": 0.10, "r": 5.99, "s": 6.33, "t": 9.06, "u": 2.76,
    "v": 0.98, "w": 2.36, "x": 0.15, "y": 1.97, "z": 0.07,
}
ENGLISH_IOC = 0.0667   # index of coincidence of English
RANDOM_IOC = 1 / 26    # ~0.0385 for uniformly random letters


@dataclass
class BreakResult:
    key: object
    plaintext: str | bytes
    score: float


# ---------------------------------------------------------------- statistics
def letters_only(text: str) -> str:
    return "".join(c for c in text.lower() if c in ALPHABET)


def chi_squared(text: str) -> float:
    """How far the text's letter counts are from English. Lower = more English-like."""
    letters = letters_only(text)
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = Counter(letters)
    return sum(
        (counts.get(ch, 0) - n * p / 100) ** 2 / (n * p / 100)
        for ch, p in ENGLISH_FREQ.items()
    )


def index_of_coincidence(text: str) -> float:
    """Chance that two random letters from the text are the same letter."""
    letters = letters_only(text)
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


# ---------------------------------------------------------------- Caesar
def break_caesar(ciphertext: str) -> BreakResult:
    """Try all 26 shifts and keep the one whose output looks most like English."""
    best = min(range(26), key=lambda s: chi_squared(caesar_decrypt(ciphertext, s)))
    pt = caesar_decrypt(ciphertext, best)
    return BreakResult(key=best, plaintext=pt, score=chi_squared(pt))


# ---------------------------------------------------------------- Vigenère
def vigenere_key_length_scores(ciphertext: str, max_len: int = 20) -> dict[int, float]:
    """Average index of coincidence of each column for every candidate key length.

    With the right key length, each column is just a Caesar cipher, so its IoC
    rises to the English value (~0.067). Wrong lengths stay near random (~0.038).
    """
    letters = letters_only(ciphertext)
    scores = {}
    for k in range(1, max_len + 1):
        cols = [letters[i::k] for i in range(k)]
        if min(len(c) for c in cols) < 2:
            break
        scores[k] = sum(index_of_coincidence(c) for c in cols) / k
    return scores


def guess_vigenere_key_length(ciphertext: str, max_len: int = 20, ratio: float = 0.85) -> int:
    """Pick the shortest key length that scores close to the best one.

    Multiples of the real length (e.g. 10 or 15 for a 5-letter key) score about as
    high as the real length, so the shortest strong candidate is the right one.
    """
    scores = vigenere_key_length_scores(ciphertext, max_len)
    best = max(scores.values())
    return min(k for k, v in scores.items() if v >= ratio * best)


def break_vigenere(ciphertext: str, max_len: int = 20) -> BreakResult:
    """Find the key length, then solve each column as a separate Caesar cipher."""
    k = guess_vigenere_key_length(ciphertext, max_len)
    letters = letters_only(ciphertext)
    key = "".join(ALPHABET[break_caesar(letters[i::k]).key] for i in range(k))
    pt = vigenere_decrypt(ciphertext, key)
    return BreakResult(key=key, plaintext=pt, score=chi_squared(pt))


# ---------------------------------------------------------------- repeating-key XOR
def _english_byte_score(data: bytes) -> float:
    """Higher = more like English text. Printable letters and spaces earn points."""
    score = 0.0
    for b in data:
        c = chr(b).lower()
        if c in ENGLISH_FREQ:
            score += ENGLISH_FREQ[c]
        elif c == " ":
            score += 13.0
        elif 32 <= b < 127 or b in (9, 10, 13):
            score += 0.5
        else:
            score -= 20.0
    return score


def break_single_byte_xor(data: bytes) -> BreakResult:
    best = max(range(256), key=lambda k: _english_byte_score(bytes(b ^ k for b in data)))
    pt = bytes(b ^ best for b in data)
    return BreakResult(key=best, plaintext=pt, score=_english_byte_score(pt))


def hamming_distance(a: bytes, b: bytes) -> int:
    """Number of differing bits between two byte strings of equal length."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def xor_key_length_scores(data: bytes, max_len: int = 40) -> dict[int, float]:
    """Normalized average Hamming distance between consecutive blocks (lower = likelier).

    Kept as a quick diagnostic; break_repeating_xor uses a more robust search.
    """
    scores = {}
    for k in range(2, max_len + 1):
        blocks = [data[i:i + k] for i in range(0, len(data) - k + 1, k)]
        if len(blocks) < 4:
            break
        pairs = list(zip(blocks, blocks[1:]))
        scores[k] = sum(hamming_distance(a, b) for a, b in pairs) / len(pairs) / k
    return scores


def break_repeating_xor(data: bytes, max_len: int = 24, tolerance: float = 0.03) -> BreakResult:
    """Solve every key size, then keep the shortest one that scores almost as well as the best.

    Longer keys always fit a little better (more freedom per column), so the
    shortest key within `tolerance` of the best score is the honest answer.
    """
    results = {}
    for k in range(1, max_len + 1):
        if len(data) // k < 8:  # too few bytes per column to trust
            break
        key = bytes(break_single_byte_xor(data[i::k]).key for i in range(k))
        pt = repeating_xor(data, key)
        results[k] = BreakResult(key=key, plaintext=pt, score=_english_byte_score(pt) / len(pt))
    best = max(r.score for r in results.values())
    k = min(k for k, r in results.items() if r.score >= best * (1 - tolerance))
    return results[k]
