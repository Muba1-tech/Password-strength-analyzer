# 🔐 Password Strength Analyzer

A lightweight Flask tool that evaluates password strength in real time — checking length, complexity, common-password usage, and reuse — and suggests a stronger alternative.

## Features

- **Length & complexity checks** — uppercase, lowercase, digits, symbols
- **Entropy estimation** — Shannon-style bits of entropy based on character pool size
- **Pattern detection** — flags repeated characters (`aaa`) and sequential runs (`abc`, `123`)
- **Common password detection** — checks against a known weak-password list
- **Stronger alternative generator** — produces a randomized, higher-entropy variant
- **Optional reuse prevention** — stores salted SHA-256 hashes (never plaintext) in a local SQLite DB to detect if a password has been used before

## Project Structure

```
password-strength-analyzer/
├── app.py       # Flask backend + analysis logic + embedded frontend
└── README.md
```

A `password_history.db` SQLite file is created automatically on first run if you use the reuse-check feature.

## Setup

```bash
pip install flask
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## How It Works

1. Enter a password in the UI.
2. Click **Analyze** — the backend scores it against 8 criteria and estimates entropy.
3. Optionally check "Check against my previous passwords" with a user ID to detect reuse (hashes are salted per-user and stored locally).
4. Review suggestions and the generated stronger alternative.

## Security Notes

- Passwords are **never stored in plaintext** — only salted SHA-256 hashes are persisted, and only if reuse-checking is enabled.
- The common-password list is a small sample for demonstration; swap in a larger breached-password corpus (e.g. `rockyou.txt` hashes) for production use.
- This tool is for educational/portfolio purposes — for real production auth systems, use a vetted library like `zxcvbn` for strength estimation and `bcrypt`/`argon2` for credential storage.

## Concepts Covered

Entropy calculation, salted hashing, common attack patterns (dictionary, sequential, repetition), and basic secure-storage principles.