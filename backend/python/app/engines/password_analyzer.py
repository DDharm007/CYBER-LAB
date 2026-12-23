import math
import re
import secrets
import string
from functools import lru_cache
from pathlib import Path
from typing import Any

LEET_TABLE = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "6": "g",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
        "2": "z",
    }
)

KEYBOARD_WALKS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
    "qazwsxedc",
)


@lru_cache(maxsize=1)
def load_common_passwords() -> frozenset[str]:
    dict_path = Path(__file__).parent / "data" / "common_passwords.txt"
    if not dict_path.exists():
        return frozenset()
    words = {
        line.strip().lower()
        for line in dict_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    return frozenset(words)


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 86_400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 31_536_000:
        return f"{seconds / 86_400:.1f} days"
    years = seconds / 31_536_000
    if years < 1000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1000:.1f}K years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f}M years"
    return f"{years / 1_000_000_000:.1f}B years"


def _shannon_entropy(password: str) -> float:
    if not password:
        return 0.0
    freq: dict[str, int] = {}
    for ch in password:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(password)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy * length, 2)


def _has_sequence(lowered: str, min_len: int = 4) -> bool:
    for i in range(len(lowered) - min_len + 1):
        chunk = lowered[i : i + min_len]
        diffs = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(min_len - 1)]
        if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
            return True
    return False


def _has_keyboard_walk(lowered: str, min_len: int = 4) -> bool:
    for walk in KEYBOARD_WALKS:
        rev = walk[::-1]
        for i in range(len(walk) - min_len + 1):
            pattern = walk[i : i + min_len]
            if pattern in lowered or rev[i : i + min_len] in lowered:
                return True
    return False


def analyze_password(password: str) -> dict[str, Any]:
    """Evaluates password strength strictly in memory without persisting or logging secrets."""
    length = len(password)
    lower_count = sum(1 for c in password if c.islower())
    upper_count = sum(1 for c in password if c.isupper())
    digit_count = sum(1 for c in password if c.isdigit())
    symbol_count = length - lower_count - upper_count - digit_count

    pool_size = 0
    if lower_count:
        pool_size += 26
    if upper_count:
        pool_size += 26
    if digit_count:
        pool_size += 10
    if symbol_count:
        pool_size += 33

    combinatorial_entropy = round(length * math.log2(pool_size), 2) if pool_size and length else 0.0
    shannon_bits = _shannon_entropy(password)

    lowered = password.lower()
    normalized = lowered.translate(LEET_TABLE)
    stripped_digits = re.sub(r"[\d!@#$%^&*._-]+$", "", lowered).translate(LEET_TABLE)

    dictionary = load_common_passwords()
    weaknesses: list[str] = []
    suggestions: list[str] = []
    penalties = 0

    if length < 8:
        weaknesses.append("Too short (< 8 characters); easily brute-forced offline.")
        suggestions.append("Use at least 14 characters (or a 4+ word passphrase).")
        penalties += 35
    elif length < 12:
        weaknesses.append("Moderate length (8–11 characters); below modern 12+ recommendation.")
        suggestions.append("Extend the password to 14–16+ characters for stronger entropy.")
        penalties += 15

    classes_used = sum(1 for c in (lower_count, upper_count, digit_count, symbol_count) if c > 0)
    if classes_used < 3:
        weaknesses.append("Limited character variety (fewer than 3 character classes).")
        suggestions.append("Mix uppercase, lowercase, digits, and special symbols.")
        penalties += 15

    is_exact_common = lowered in dictionary
    is_leet_common = normalized in dictionary or stripped_digits in dictionary
    if is_exact_common:
        weaknesses.append("Matches a known common password in the local dictionary.")
        suggestions.append("Avoid dictionary words and widely reused passwords.")
        penalties += 45
    elif is_leet_common and len(stripped_digits) >= 4:
        weaknesses.append("Predictable l33tspeak or suffix variant of a common dictionary word.")
        suggestions.append("Simple character substitutions (e.g. @ for a) are cracked quickly.")
        penalties += 30

    if re.search(r"(.)\1{2,}", password):
        weaknesses.append("Contains repeated consecutive characters (e.g. aaa or 111).")
        suggestions.append("Avoid repeating characters sequentially.")
        penalties += 12

    if _has_sequence(lowered):
        weaknesses.append(
            "Contains an ascending or descending character sequence (e.g. 1234/abcd)."
        )
        suggestions.append("Break up predictable alphabetical or numerical runs.")
        penalties += 15

    if _has_keyboard_walk(lowered):
        weaknesses.append("Contains a common keyboard walk pattern (e.g. qwerty/asdf).")
        suggestions.append("Avoid adjacent keyboard rows.")
        penalties += 15

    if re.search(r"(19\d\d|20\d\d)", password):
        weaknesses.append("Contains a 4-digit year pattern (common guess target).")
        suggestions.append("Remove birth years or calendar dates.")
        penalties += 10

    effective_entropy = max(0.0, round(min(combinatorial_entropy, shannon_bits + 24.0), 2))
    if is_exact_common:
        effective_entropy = min(effective_entropy, 18.0)
    elif is_leet_common:
        effective_entropy = min(effective_entropy, 34.0)

    raw_score = min(100.0, effective_entropy * 1.15) - penalties
    score = max(0, min(100, int(round(raw_score))))

    if score < 25:
        strength = "very_weak"
    elif score < 45:
        strength = "weak"
    elif score < 65:
        strength = "moderate"
    elif score < 85:
        strength = "strong"
    else:
        strength = "very_strong"

    guesses = 2 ** min(effective_entropy, 100.0)
    # Conservative offline attacker rates
    sha256_seconds = guesses / 1e10
    argon2_seconds = guesses / 1e4

    if not suggestions and strength in {"strong", "very_strong"}:
        suggestions.append("Store this password in a reputable password manager and enable MFA.")

    return {
        "score": score,
        "strength": strength,
        "length": length,
        "pool_size": pool_size,
        "entropy_bits": effective_entropy,
        "shannon_entropy_bits": shannon_bits,
        "character_distribution": {
            "lowercase": lower_count,
            "uppercase": upper_count,
            "digits": digit_count,
            "symbols": symbol_count,
        },
        "crack_time_estimates": {
            "fast_gpu_sha256": _format_duration(sha256_seconds),
            "hardened_argon2id": _format_duration(argon2_seconds),
        },
        "weaknesses": weaknesses,
        "suggestions": suggestions,
        "dictionary_match": is_exact_common or is_leet_common,
    }


def generate_secure_password(length: int = 20, include_symbols: bool = True) -> str:
    safe_len = max(12, min(length, 64))
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits
    symbols = "!@#$%^&*()-_=+[]"
    if include_symbols:
        alphabet += symbols

    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(safe_len))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and (not include_symbols or any(c in symbols for c in candidate))
        ):
            return candidate
