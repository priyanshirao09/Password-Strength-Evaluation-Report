# Task 6 — Create a Strong Password and Evaluate Its Strength

**Internship:** ShadowFox Cyber Security Internship  
**Tool Used:** passwordmeter.com (online) + custom Python analyzer  
**Objective:** Understand what makes a password strong by testing multiple passwords of varying complexity against both an online strength checker and a custom-built Python script.

---

## Repository Structure

```
task6-password-strength/
├── README.md
├── report.md
├── password_analyzer.py
└── screenshots/
    ├── ss1.png   # abc123       — Very Weak
    ├── ss2.png   # welcome1     — Very Weak
    ├── ss3.png   # Password1!   — Very Weak
    ├── ss4.png   # BlueSky@99   — Fair
    ├── ss5.png   # Tr0ub4dor&3! — Strong
    ├── ss6.png   # Xk#8mQ!2vNp$7rL — Strong
    └── ss7.png   # River-Stone-Eagle-Flame — Very Strong
```

---

## Approach

Two complementary methods were used:

**1. Online Tool (passwordmeter.com)** — 7 passwords tested across complexity levels. Results recorded: strength rating, entropy (bits), and time-to-crack under three scenarios (online guessing, bcrypt database, MD5/SHA-1 database).

**2. Custom Python Analyzer (`password_analyzer.py`)** — A script built from scratch that computes Shannon entropy, scores passwords on length, character variety, and pattern penalties (common passwords, sequential patterns, leet substitutions), and estimates crack time at 1 billion guesses/sec.

---

## passwordmeter.com Results

| Password | Strength | Entropy | Fast DB Crack |
|----------|----------|---------|---------------|
| abc123 | Very Weak | ~undefined | Instantly |
| welcome1 | Very Weak | ~undefined | Instantly |
| Password1! | Very Weak | ~undefined | Instantly |
| BlueSky@99 | Fair | ~66 bits | 6 years |
| Tr0ub4dor&3! | Strong | ~79 bits | 55K years |
| Xk#8mQ!2vNp$7rL | Strong | ~98 bits | 45B years |
| River-Stone-Eagle-Flame | Very Strong | ~147 bits | > 1 trillion years |

---

## Python Analyzer Results

| Password | Score | Strength | Entropy | Crack Time (1B/sec) |
|----------|-------|----------|---------|----------------------|
| 123456 | 0/100 | Very Weak | 19.93 bits | Instantly |
| welcome | 0/100 | Very Weak | 32.90 bits | 8 seconds |
| Password1 | 40/100 | Medium | 53.59 bits | 156.9 days |
| P@ssw0rd! | 75/100 | Strong | 58.99 bits | 18.2 years |
| Tr0ub4dor&3 | 75/100 | Strong | 72.10 bits | 1.6 × 10⁵ years |
| M#9kL$2pQr!7vX | 90/100 | Very Strong | 91.76 bits | 1.33 × 10¹¹ years |
| correct-horse-battery-staple | 55/100 | Medium* | 131.61 bits | 1.32 × 10²³ years |

*Score is lower because the script penalizes missing uppercase/digits — passphrase entropy (131 bits) tells the real story.

---

## Key Takeaways

- Breach-listed passwords crack instantly regardless of visible complexity
- Entropy (bits) is the true security measure — not surface-level complexity rules
- A 16-character random string reaches ~98 bits, sufficient for all practical threats
- Passphrases achieve the highest entropy (131–147 bits) and remain human-memorable
- The Python script and online tool diverge on passphrases — entropy bits are the correct metric

---

## Best Practices

- Minimum 16 characters for high-value accounts
- Use all four character types: uppercase, lowercase, digits, symbols
- Use a passphrase (4+ random unrelated words) for master passwords
- Never reuse passwords; use a password manager
- Check against breach databases before use
- Enable MFA as an independent second layer

---

## Common Attack Types

**Brute Force** — tries all character combinations; defeated by length and large character sets.  
**Dictionary Attack** — uses wordlists including leet substitutions; defeated by randomness and passphrases.  
**Credential Stuffing** — replays breach-leaked pairs; defeated by unique passwords per account.
