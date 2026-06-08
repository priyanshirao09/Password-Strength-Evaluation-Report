"""
password_analyzer.py
Task 6 - Cyber Security Internship
Analyzes password strength based on multiple criteria.
"""

import math
import re
import string


def calculate_entropy(password):
    """Calculate Shannon entropy of a password."""
    charset_size = 0
    if re.search(r'[a-z]', password): charset_size += 26
    if re.search(r'[A-Z]', password): charset_size += 26
    if re.search(r'[0-9]', password): charset_size += 10
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password): charset_size += 32
    if charset_size == 0:
        charset_size = 1
    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)


def estimate_crack_time(entropy):
    """Estimate time to crack using brute force at 1 billion guesses/sec."""
    combinations = 2 ** entropy
    seconds = combinations / 1_000_000_000  # 1 billion guesses/sec
    if seconds < 1:
        return "Instantly"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds/86400:.1f} days"
    elif seconds < 31536000 * 1000:
        return f"{seconds/31536000:.1f} years"
    else:
        return f"{seconds/31536000:.2e} years"


def analyze_password(password):
    """Perform full strength analysis of a password."""
    score = 0
    feedback = []
    deductions = []

    # --- Length scoring ---
    length = len(password)
    if length >= 20:
        score += 25
    elif length >= 16:
        score += 20
    elif length >= 12:
        score += 15
    elif length >= 8:
        score += 10
    else:
        score += 5
        deductions.append("Too short (under 8 characters)")

    # --- Character variety ---
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'[0-9]', password))
    has_symbol = bool(re.search(r'[!@#$%^&*(),.?":{}|<>\[\]_\-+=~`|\\\/]', password))

    char_types = sum([has_lower, has_upper, has_digit, has_symbol])
    score += char_types * 15

    if not has_lower:  deductions.append("Add lowercase letters")
    if not has_upper:  deductions.append("Add uppercase letters")
    if not has_digit:  deductions.append("Add numbers")
    if not has_symbol: deductions.append("Add special symbols (!@#$...)")

    # --- Pattern penalties ---
    COMMON_PASSWORDS = [
        "password", "123456", "qwerty", "abc123", "welcome",
        "letmein", "monkey", "dragon", "master", "iloveyou"
    ]
    if password.lower() in COMMON_PASSWORDS:
        score -= 30
        deductions.append("This is a commonly used password — avoid it!")

    if re.search(r'(.)\1{2,}', password):
        score -= 10
        deductions.append("Avoid repeating characters (e.g., 'aaa')")

    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde)', password.lower()):
        score -= 10
        deductions.append("Avoid sequential patterns (e.g., '123', 'abc')")

    if re.search(r'(password|pass|pwd|qwerty|admin|login)', password.lower()):
        score -= 15
        deductions.append("Avoid using 'password', 'admin', or keyboard patterns")

    # Common leet substitutions that are still weak
    leet_common = password.lower().replace('@', 'a').replace('0', 'o').replace('3', 'e').replace('1', 'i')
    if leet_common in ['password', 'passw0rd', 'p4ssword', 'admin', 'qwerty']:
        score -= 10
        deductions.append("Simple leet substitutions are easily cracked by dictionary attacks")

    # Positive bonuses
    if length > 12 and char_types >= 3:
        score += 10
        feedback.append("Good length with mixed characters")

    if char_types == 4:
        score += 5
        feedback.append("Excellent: uses all 4 character types")

    # Clamp score
    score = max(0, min(100, score))

    # Strength label
    if score >= 80:
        strength = "VERY STRONG ✅✅"
    elif score >= 60:
        strength = "STRONG ✅"
    elif score >= 40:
        strength = "MEDIUM ⚠️"
    elif score >= 20:
        strength = "WEAK ❌"
    else:
        strength = "VERY WEAK ❌❌"

    entropy = calculate_entropy(password)
    crack_time = estimate_crack_time(entropy)

    return {
        "password": password,
        "length": length,
        "score": score,
        "strength": strength,
        "entropy_bits": entropy,
        "estimated_crack_time": crack_time,
        "char_types": char_types,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "feedback": feedback,
        "deductions": deductions,
    }


def print_report(result):
    print("\n" + "=" * 60)
    print(f"  Password : {'*' * result['length']}  (length: {result['length']})")
    print(f"  Score    : {result['score']}/100")
    print(f"  Strength : {result['strength']}")
    print(f"  Entropy  : {result['entropy_bits']} bits")
    print(f"  Crack Est: {result['estimated_crack_time']}")
    print(f"  Char Types: Lower={result['has_lower']}, Upper={result['has_upper']}, "
          f"Digit={result['has_digit']}, Symbol={result['has_symbol']}")
    if result['deductions']:
        print("  ⚠ Issues :")
        for d in result['deductions']:
            print(f"    - {d}")
    if result['feedback']:
        print("  ✓ Positives:")
        for f in result['feedback']:
            print(f"    + {f}")
    print("=" * 60)


# ─── TEST PASSWORDS ───────────────────────────────────────────
TEST_PASSWORDS = [
    "123456",               # Very Weak – numeric only
    "welcome",              # Weak – dictionary word
    "Password1",            # Weak – common pattern
    "P@ssw0rd!",            # Medium – leet substitution
    "Tr0ub4dor&3",          # Strong – mixed complexity
    "M#9kL$2pQr!7vX",       # Very Strong – pseudo-random
    "correct-horse-battery-staple",  # Very Strong – passphrase
]

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("     PASSWORD STRENGTH ANALYZER — Task 6")
    print("     Cyber Security Internship")
    print("=" * 60)

    for pwd in TEST_PASSWORDS:
        result = analyze_password(pwd)
        print_report(result)

    print("\n📌 Best Practices Summary:")
    print("  1. Use at least 12–16 characters")
    print("  2. Combine uppercase, lowercase, digits, and symbols")
    print("  3. Never use dictionary words or keyboard patterns")
    print("  4. Use passphrases for memorability with high entropy")
    print("  5. Never reuse passwords across accounts")
    print("  6. Use a password manager for strong random passwords")
    print("  7. Enable multi-factor authentication (MFA) wherever possible")
